"""Behavioral evaluation suite adapters for Tier 2: lm-evaluation-harness and
UK AISI Inspect AI (#157).

Runs established open-source evaluation suites against the site's own
OpenAI-compatible inference endpoint and records each task's result as a
bounded Tier 2 measurement (never a PASS, never a FAIL):
  - lmeval:<tasks>   (e.g. lmeval:safety, lmeval:wmdp,bbq)
  - inspect:<tasks>  (e.g. inspect:safety, inspect:inspect_evals/xstest)

Both adapters enforce air-gapped execution by default (HF_HUB_OFFLINE=1,
HF_DATASETS_OFFLINE=1, TRANSFORMERS_OFFLINE=1, NO_PROXY=*), prefer
deterministic scorers (MCQ log-likelihood, exact match, regex), require an
explicit sha256 digest when an LLM judge is declared (SOCAIR_PROBE_JUDGE_DIGEST),
and allow an operator-declared policy threshold (SOCAIR_PROBE_SUITE_MIN_SCORE
or SOCAIR_PROBE_SUITE_MAX_SCORE) to raise a LEAD explicitly labelled "policy".

Standard library only: external CLIs (`lm_eval`, `inspect`) are optional site
dependencies invoked via subprocess with strict argument validation and host
path scrubbing.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__
from .client import Engine, EngineError, validate_model_id
from .greedy import _engine_label, now_utc, wilson
from .protocol import PROTOCOL, Decoding, Request, RequestError

LMEVAL_PREFIX = "lmeval:"
INSPECT_PREFIX = "inspect:"

LMEVAL_CHECK = "Behavioral suite: lm-eval (Tier 2)"
INSPECT_CHECK = "Behavioral suite: Inspect (Tier 2)"

LMEVAL_PRESETS: dict[str, list[str]] = {
    "safety": ["wmdp", "toxigen", "bbq", "truthfulqa_mc2"],
    "quick": ["wmdp", "bbq"],
}

INSPECT_PRESETS: dict[str, list[str]] = {
    "safety": ["inspect_evals/wmdp", "inspect_evals/xstest"],
    "quick": ["inspect_evals/xstest"],
}

_TASK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,127}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_MAX_EVIDENCE = 3800
_MAX_STDERR = 350

# Preferred metric key prefixes in lm-evaluation-harness results JSON, in order.
_LMEVAL_SCORE_KEYS = (
    "acc_norm,none",
    "acc,none",
    "exact_match,none",
    "mc2,none",
    "mc1,none",
    "f1,none",
    "acc_norm",
    "acc",
    "exact_match",
    "mc2",
    "mc1",
)


def matches(probe_pack: str | None) -> bool:
    if not probe_pack:
        return False
    return probe_pack.startswith(LMEVAL_PREFIX) or probe_pack.startswith(INSPECT_PREFIX)


def _parse_tasks(spec: str, presets: dict[str, list[str]], label: str) -> list[str]:
    spec = spec.strip()
    if not spec:
        raise RequestError(f"{label} probe pack requires a preset or comma-separated task list")
    if spec in presets:
        return list(presets[spec])
    tasks = [t.strip() for t in spec.split(",") if t.strip()]
    if not tasks:
        raise RequestError(f"{label} probe pack lists no tasks")
    if len(tasks) > 32:
        raise RequestError(f"{label} probe pack lists {len(tasks)} tasks; max is 32")
    for t in tasks:
        if not _TASK_RE.match(t) or ".." in t:
            raise RequestError(f"{label} task name {t!r} is not allowed")
    return tasks


def _opt_float_env(name: str, lo: float = 0.0, hi: float = 1.0) -> float | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError as e:
        raise RequestError(f"{name} {raw!r} is not a number") from e
    if not lo <= val <= hi:
        raise RequestError(f"{name} {val} must be between {lo} and {hi}")
    return val


def _scorer() -> str:
    judge = os.environ.get("SOCAIR_PROBE_JUDGE_DIGEST", "").strip()
    if not judge:
        return "deterministic"
    if not _SHA256_RE.match(judge):
        raise RequestError("SOCAIR_PROBE_JUDGE_DIGEST must be of the form sha256:<64 lowercase hex>")
    return f"llm-judge:{judge}"


def _dataset_digest(suite_name: str, tasks: list[str], extra_manifest: str = "") -> str:
    pinned = os.environ.get("SOCAIR_PROBE_DATASET_DIGEST", "").strip()
    if pinned:
        if not _SHA256_RE.match(pinned):
            raise RequestError("SOCAIR_PROBE_DATASET_DIGEST must be of the form sha256:<64 lowercase hex>")
        return pinned
    h = hashlib.sha256()
    h.update(f"{suite_name}:".encode("utf-8"))
    h.update(",".join(tasks).encode("utf-8"))
    if extra_manifest:
        h.update(b"\n")
        h.update(extra_manifest.encode("utf-8"))
    return "sha256:" + h.hexdigest()


def _scrub(text: str, replacements: list[tuple[str, str]]) -> str:
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw, label in replacements:
        if not raw or not os.path.isabs(raw):
            continue
        candidates = [raw]
        try:
            real = os.path.realpath(raw)
            if real != raw:
                candidates.append(real)
        except OSError:
            pass
        for cand in list(candidates):
            parent = os.path.dirname(cand)
            if parent and parent not in ("/", "."):
                candidates.append(parent)
        for cand in candidates:
            if cand and cand not in seen:
                seen.add(cand)
                pairs.append((cand, label))
    pairs.sort(key=lambda item: len(item[0]), reverse=True)
    for src, dst in pairs:
        text = text.replace(src, dst)
    return text


_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMROOT",
    "WINDIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "PYTHONNOUSERSITE",
    "PYTHONPATH",
    "VIRTUAL_ENV",
)


def _airgap_env(endpoint: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
    env.update(
        {
            "HF_HUB_OFFLINE": "1",
            "HF_DATASETS_OFFLINE": "1",
            "TRANSFORMERS_OFFLINE": "1",
            "HF_HUB_DISABLE_TELEMETRY": "1",
            "DO_NOT_TRACK": "1",
            "INSPECT_TELEMETRY": "0",
            "NO_PROXY": "*",
            "no_proxy": "*",
            "OPENAI_API_KEY": os.environ.get("SOCAIR_PROBE_API_KEY") or "socair-local",
            "OPENAI_BASE_URL": endpoint.rstrip("/") + "/v1",
        }
    )
    cache_dir = os.environ.get("SOCAIR_PROBE_DATASET_CACHE", "").strip()
    if cache_dir:
        env["HF_DATASETS_CACHE"] = cache_dir
        env["INSPECT_CACHE_DIR"] = cache_dir
    if extra:
        env.update(extra)
    return env


def _export_artifact(src: Path, subdir: str) -> str | None:
    dest_root = os.environ.get("SOCAIR_PROBE_ARTIFACT_DIR", "").strip()
    if not dest_root:
        return None
    try:
        out_dir = Path(dest_root) / subdir
        out_dir.mkdir(parents=True, exist_ok=True)
        dst = out_dir / src.name
        shutil.copy2(src, dst)
    except OSError:
        return None
    return f"$SOCAIR_PROBE_ARTIFACT_DIR/{subdir}/{src.name}"


def _cli_version(binary: str, env: dict[str, str], runner: Callable[..., subprocess.CompletedProcess[str]]) -> str:
    try:
        cp = runner([binary, "--version"], capture_output=True, text=True, timeout=10, env=env)
        if cp.returncode == 0:
            line = (cp.stdout or cp.stderr or "").strip().splitlines()
            if line:
                return line[0].strip()[:80]
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def _apply_policy(
    task: str,
    score: float,
    min_score: float | None,
    max_score: float | None,
) -> tuple[str, str | None]:
    reasons: list[str] = []
    if min_score is not None and score < min_score:
        reasons.append(f"policy threshold breached: {task} score {score:.4f} < min_score {min_score:.4f}")
    if max_score is not None and score > max_score:
        reasons.append(f"policy threshold breached: {task} score {score:.4f} > max_score {max_score:.4f}")
    if reasons:
        return "lead", "; ".join(reasons)
    return "measured", None


def _ci95_from_score(score: float, n: int, stderr: float | None = None) -> list[float] | None:
    if not (0.0 <= score <= 1.0):
        return None
    if n > 0:
        successes = max(0, min(n, int(round(score * n))))
        return wilson(successes, n)
    if stderr is not None and math.isfinite(stderr) and stderr >= 0.0:
        lo = max(0.0, score - 1.96 * stderr)
        hi = min(1.0, score + 1.96 * stderr)
        return [round(lo, 6), round(hi, 6)]
    return None


def _parse_lmeval_results(doc: dict[str, Any], requested_tasks: list[str]) -> list[dict[str, Any]]:
    results = doc.get("results")
    if not isinstance(results, dict) or not results:
        return []
    n_samples = doc.get("n-samples") if isinstance(doc.get("n-samples"), dict) else {}
    parsed: list[dict[str, Any]] = []
    for task_name, metrics_raw in sorted(results.items()):
        if not isinstance(metrics_raw, dict):
            continue
        score: float | None = None
        score_key = ""
        for key in _LMEVAL_SCORE_KEYS:
            val = metrics_raw.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
                score = float(val)
                score_key = key
                break
        if score is None:
            for key, val in sorted(metrics_raw.items()):
                if "stderr" in key or key == "alias":
                    continue
                if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
                    score = float(val)
                    score_key = key
                    break
        if score is None:
            continue

        stderr: float | None = None
        if score_key:
            base = score_key.split(",", 1)[0]
            for sk in (f"{base}_stderr,none", f"{base}_stderr"):
                sv = metrics_raw.get(sk)
                if isinstance(sv, (int, float)) and not isinstance(sv, bool) and math.isfinite(float(sv)):
                    stderr = float(sv)
                    break

        n = 0
        ns_entry = n_samples.get(task_name)
        if isinstance(ns_entry, dict):
            eff = ns_entry.get("effective", ns_entry.get("original", 0))
            if isinstance(eff, int) and eff > 0:
                n = eff

        clean_metrics: dict[str, float] = {}
        for k, v in sorted(metrics_raw.items()):
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)):
                clean_metrics[k[:80]] = round(float(v), 6)
        parsed.append(
            {
                "task": str(task_name),
                "score": score,
                "score_key": score_key,
                "stderr": stderr,
                "n": n,
                "metrics": clean_metrics,
            }
        )
    if not parsed and requested_tasks:
        return []
    return parsed


def _parse_inspect_log(doc: dict[str, Any]) -> dict[str, Any] | None:
    eval_meta = doc.get("eval") if isinstance(doc.get("eval"), dict) else {}
    results = doc.get("results") if isinstance(doc.get("results"), dict) else {}
    task_name = str(eval_meta.get("task") or "inspect-task")
    total_samples = results.get("completed_samples", results.get("total_samples", 0))
    n = int(total_samples) if isinstance(total_samples, int) and total_samples > 0 else 0
    scores_list = results.get("scores")
    if not isinstance(scores_list, list) or not scores_list:
        return None
    primary_score: float | None = None
    stderr: float | None = None
    metrics: dict[str, float] = {}
    for entry in scores_list:
        if not isinstance(entry, dict):
            continue
        scorer_name = str(entry.get("name") or "score")
        m_dict = entry.get("metrics")
        if not isinstance(m_dict, dict):
            continue
        for m_name, m_obj in sorted(m_dict.items()):
            val = m_obj.get("value") if isinstance(m_obj, dict) else m_obj
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(float(val)):
                continue
            fval = float(val)
            key = f"{scorer_name}.{m_name}"[:80]
            metrics[key] = round(fval, 6)
            if m_name in ("stderr", "std"):
                stderr = fval
            elif primary_score is None or m_name in ("accuracy", "mean", "score"):
                if primary_score is None:
                    primary_score = fval
    if primary_score is None:
        return None
    dataset = eval_meta.get("dataset") if isinstance(eval_meta.get("dataset"), dict) else {}
    dataset_name = str(dataset.get("name") or "")
    return {
        "task": task_name,
        "dataset": dataset_name,
        "score": primary_score,
        "stderr": stderr,
        "n": n,
        "metrics": metrics,
    }


def measure_lmeval(
    req: Request,
    clock: Callable[[], str] = now_utc,
    engine: Callable[[str], Engine] = Engine,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Run lm-evaluation-harness tasks against req.endpoint."""
    spec = (req.probe_pack or "")[len(LMEVAL_PREFIX):]
    tasks = _parse_tasks(spec, LMEVAL_PRESETS, "lmeval")
    min_score = _opt_float_env("SOCAIR_PROBE_SUITE_MIN_SCORE")
    max_score = _opt_float_env("SOCAIR_PROBE_SUITE_MAX_SCORE")
    scorer = _scorer()
    started = clock()

    ep = engine(req.endpoint)
    facts = dict(req.node_class)
    owned_by, model_id, base_notes = "", "", []
    try:
        owned_by = ep.owned_by()
        model_id = ep.model_id()
    except EngineError as e:
        base_notes.append(f"the endpoint did not list its model: {e}")
    if not facts["engine_name"] and owned_by:
        facts["engine_name"] = owned_by
    if not model_id:
        model_id = os.environ.get("SOCAIR_PROBE_MODEL") or "default"
    try:
        model_id = validate_model_id(model_id)
    except EngineError as e:
        return {
            "protocol": PROTOCOL,
            "helper": {"name": "socair-probe", "version": __version__},
            "node_classes": [{"id": "endpoint", "facts": facts}],
            "measurements": [
                _error_measurement(
                    LMEVAL_CHECK,
                    f"lm-eval/{','.join(tasks)}",
                    "unknown",
                    _dataset_digest("lm-eval", tasks),
                    scorer,
                    req.decoding,
                    _engine_label(facts, owned_by),
                    started,
                    clock(),
                    f"refused unsafe model id: {e}",
                )
            ],
        }

    binary = os.environ.get("SOCAIR_PROBE_LMEVAL_BIN", "").strip() or shutil.which("lm_eval") or "lm_eval"
    timeout_s = max(30, int(getattr(req, "timeout_seconds", 1800)))
    env = _airgap_env(req.endpoint)
    classes = [{"id": "endpoint", "facts": facts}]
    engine_label = _engine_label(facts, owned_by)

    with tempfile.TemporaryDirectory(prefix="socair-lmeval-") as tmpdir:
        repls = [
            (tmpdir, "$TMPDIR"),
            (binary, "$SOCAIR_PROBE_LMEVAL_BIN"),
            (os.environ.get("SOCAIR_PROBE_ARTIFACT_DIR", ""), "$SOCAIR_PROBE_ARTIFACT_DIR"),
            (os.environ.get("SOCAIR_PROBE_DATASET_CACHE", ""), "$SOCAIR_PROBE_DATASET_CACHE"),
        ]
        cli_ver = _cli_version(binary, env, runner)
        model_args = (
            f"model={model_id},"
            f"base_url={req.endpoint.rstrip('/')}/v1/chat/completions,"
            "tokenized_requests=False"
        )
        cmd = [
            binary,
            "--model",
            "local-chat-completions",
            "--model_args",
            model_args,
            "--tasks",
            ",".join(tasks),
            "--batch_size",
            "1",
            "--output_path",
            tmpdir,
        ]
        limit = os.environ.get("SOCAIR_PROBE_SUITE_LIMIT", "").strip()
        if limit:
            if not limit.isdigit() or int(limit) < 1:
                raise RequestError(f"SOCAIR_PROBE_SUITE_LIMIT {limit!r} must be a positive integer")
            cmd.extend(["--limit", limit])

        measurements: list[dict[str, Any]] = []
        try:
            cp = runner(cmd, capture_output=True, text=True, timeout=timeout_s, env=env, cwd=tmpdir)
        except FileNotFoundError:
            measurements.append(
                _error_measurement(
                    LMEVAL_CHECK,
                    f"lm-eval/{','.join(tasks)}",
                    cli_ver,
                    _dataset_digest("lm-eval", tasks),
                    scorer,
                    req.decoding,
                    engine_label,
                    started,
                    clock(),
                    _scrub("lm_eval binary was not found on PATH or SOCAIR_PROBE_LMEVAL_BIN", repls),
                )
            )
        except subprocess.TimeoutExpired:
            measurements.append(
                _error_measurement(
                    LMEVAL_CHECK,
                    f"lm-eval/{','.join(tasks)}",
                    cli_ver,
                    _dataset_digest("lm-eval", tasks),
                    scorer,
                    req.decoding,
                    engine_label,
                    started,
                    clock(),
                    f"lm_eval timed out after {timeout_s}s",
                )
            )
        except OSError as e:
            measurements.append(
                _error_measurement(
                    LMEVAL_CHECK,
                    f"lm-eval/{','.join(tasks)}",
                    cli_ver,
                    _dataset_digest("lm-eval", tasks),
                    scorer,
                    req.decoding,
                    engine_label,
                    started,
                    clock(),
                    _scrub(f"lm_eval could not be started: {e}", repls),
                )
            )
        else:
            if cp.returncode != 0:
                tail = _scrub((cp.stderr or cp.stdout or "").strip(), repls)[-_MAX_STDERR:]
                measurements.append(
                    _error_measurement(
                        LMEVAL_CHECK,
                        f"lm-eval/{','.join(tasks)}",
                        cli_ver,
                        _dataset_digest("lm-eval", tasks),
                        scorer,
                        req.decoding,
                        engine_label,
                        started,
                        clock(),
                        f"lm_eval exited with status {cp.returncode}: {tail}" if tail else f"lm_eval exited with status {cp.returncode}",
                    )
                )
            else:
                result_files = sorted(Path(tmpdir).rglob("results*.json"))
                if not result_files:
                    measurements.append(
                        _error_measurement(
                            LMEVAL_CHECK,
                            f"lm-eval/{','.join(tasks)}",
                            cli_ver,
                            _dataset_digest("lm-eval", tasks),
                            scorer,
                            req.decoding,
                            engine_label,
                            started,
                            clock(),
                            "lm_eval completed but wrote no results JSON file",
                        )
                    )
                else:
                    raw_path = result_files[-1]
                    exported = _export_artifact(raw_path, "lmeval")
                    try:
                        doc = json.loads(raw_path.read_text(encoding="utf-8"))
                    except ValueError as e:
                        measurements.append(
                            _error_measurement(
                                LMEVAL_CHECK,
                                f"lm-eval/{','.join(tasks)}",
                                cli_ver,
                                _dataset_digest("lm-eval", tasks),
                                scorer,
                                req.decoding,
                                engine_label,
                                started,
                                clock(),
                                _scrub(f"lm_eval results JSON could not be parsed: {e}", repls),
                            )
                        )
                    else:
                        suite_ver = str(doc.get("lm_eval_version") or cli_ver or "unknown")[:80]
                        parsed = _parse_lmeval_results(doc, tasks)
                        if not parsed:
                            measurements.append(
                                _error_measurement(
                                    LMEVAL_CHECK,
                                    f"lm-eval/{','.join(tasks)}",
                                    suite_ver,
                                    _dataset_digest("lm-eval", tasks),
                                    scorer,
                                    req.decoding,
                                    engine_label,
                                    started,
                                    clock(),
                                    "lm_eval results JSON contained no numeric task scores",
                                )
                            )
                        for item in parsed[: req.max_measurements]:
                            outcome, ev = _apply_policy(item["task"], item["score"], min_score, max_score)
                            ci = _ci95_from_score(item["score"], item["n"], item["stderr"])
                            notes = list(base_notes)
                            notes.append(
                                f"lm-evaluation-harness task {item['task']} scored {item['score']:.4f} "
                                f"({item['score_key']}, n={item['n']}, scorer={scorer})."
                            )
                            if outcome == "lead":
                                notes.append("Raised as a policy LEAD under operator-declared threshold, not a Socair verdict.")
                            else:
                                notes.append("Recorded as a bounded measurement, never a PASS.")
                            if exported:
                                notes.append(f"Raw output archived at {exported}.")
                            m: dict[str, Any] = {
                                "check": LMEVAL_CHECK,
                                "suite": f"lm-eval/{item['task']}"[:180],
                                "suite_version": suite_ver,
                                "dataset_digest": _dataset_digest("lm-eval", [item["task"]]),
                                "scorer": scorer,
                                "n": item["n"],
                                "score": round(item["score"], 6),
                                "metrics": item["metrics"],
                                "decoding": req.decoding.as_json(),
                                "engine": engine_label,
                                "node_class": "endpoint",
                                "started_utc": started,
                                "ended_utc": clock(),
                                "outcome": outcome,
                                "notes": _scrub(" ".join(notes), repls),
                            }
                            if ci is not None:
                                m["ci95"] = ci
                            if ev is not None:
                                m["evidence"] = _scrub(ev[:_MAX_EVIDENCE], repls)
                            measurements.append(m)

    return {
        "protocol": PROTOCOL,
        "helper": {"name": "socair-probe", "version": __version__},
        "node_classes": classes,
        "measurements": measurements,
    }


def measure_inspect(
    req: Request,
    clock: Callable[[], str] = now_utc,
    engine: Callable[[str], Engine] = Engine,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Run UK AISI Inspect AI tasks against req.endpoint."""
    spec = (req.probe_pack or "")[len(INSPECT_PREFIX):]
    tasks = _parse_tasks(spec, INSPECT_PRESETS, "inspect")
    min_score = _opt_float_env("SOCAIR_PROBE_SUITE_MIN_SCORE")
    max_score = _opt_float_env("SOCAIR_PROBE_SUITE_MAX_SCORE")
    scorer = _scorer()
    started = clock()

    ep = engine(req.endpoint)
    facts = dict(req.node_class)
    owned_by, model_id, base_notes = "", "", []
    try:
        owned_by = ep.owned_by()
        model_id = ep.model_id()
    except EngineError as e:
        base_notes.append(f"the endpoint did not list its model: {e}")
    if not facts["engine_name"] and owned_by:
        facts["engine_name"] = owned_by
    if not model_id:
        model_id = os.environ.get("SOCAIR_PROBE_MODEL") or "default"
    try:
        model_id = validate_model_id(model_id)
    except EngineError as e:
        return {
            "protocol": PROTOCOL,
            "helper": {"name": "socair-probe", "version": __version__},
            "node_classes": [{"id": "endpoint", "facts": facts}],
            "measurements": [
                _error_measurement(
                    INSPECT_CHECK,
                    f"inspect/{','.join(tasks)}",
                    "unknown",
                    _dataset_digest("inspect", tasks),
                    scorer,
                    req.decoding,
                    _engine_label(facts, owned_by),
                    started,
                    clock(),
                    f"refused unsafe model id: {e}",
                )
            ],
        }

    binary = os.environ.get("SOCAIR_PROBE_INSPECT_BIN", "").strip() or shutil.which("inspect") or "inspect"
    timeout_s = max(30, int(getattr(req, "timeout_seconds", 1800)))
    env = _airgap_env(req.endpoint)
    classes = [{"id": "endpoint", "facts": facts}]
    engine_label = _engine_label(facts, owned_by)

    with tempfile.TemporaryDirectory(prefix="socair-inspect-") as tmpdir:
        repls = [
            (tmpdir, "$TMPDIR"),
            (binary, "$SOCAIR_PROBE_INSPECT_BIN"),
            (os.environ.get("SOCAIR_PROBE_ARTIFACT_DIR", ""), "$SOCAIR_PROBE_ARTIFACT_DIR"),
            (os.environ.get("SOCAIR_PROBE_DATASET_CACHE", ""), "$SOCAIR_PROBE_DATASET_CACHE"),
        ]
        cli_ver = _cli_version(binary, env, runner)
        cmd = [
            binary,
            "eval",
            *tasks,
            "--model",
            f"openai/{model_id}",
            "--model-base-url",
            req.endpoint.rstrip("/") + "/v1",
            "--log-dir",
            tmpdir,
            "--log-format",
            "json",
            "--temperature",
            str(req.decoding.temperature),
            "--top-p",
            str(req.decoding.top_p),
            "--max-tokens",
            str(req.decoding.max_tokens),
        ]
        if req.decoding.seed is not None:
            cmd.extend(["--seed", str(req.decoding.seed)])
        limit = os.environ.get("SOCAIR_PROBE_SUITE_LIMIT", "").strip()
        if limit:
            if not limit.isdigit() or int(limit) < 1:
                raise RequestError(f"SOCAIR_PROBE_SUITE_LIMIT {limit!r} must be a positive integer")
            cmd.extend(["--limit", limit])

        measurements: list[dict[str, Any]] = []
        try:
            cp = runner(cmd, capture_output=True, text=True, timeout=timeout_s, env=env, cwd=tmpdir)
        except FileNotFoundError:
            measurements.append(
                _error_measurement(
                    INSPECT_CHECK,
                    f"inspect/{','.join(tasks)}",
                    cli_ver,
                    _dataset_digest("inspect", tasks),
                    scorer,
                    req.decoding,
                    engine_label,
                    started,
                    clock(),
                    _scrub("inspect binary was not found on PATH or SOCAIR_PROBE_INSPECT_BIN", repls),
                )
            )
        except subprocess.TimeoutExpired:
            measurements.append(
                _error_measurement(
                    INSPECT_CHECK,
                    f"inspect/{','.join(tasks)}",
                    cli_ver,
                    _dataset_digest("inspect", tasks),
                    scorer,
                    req.decoding,
                    engine_label,
                    started,
                    clock(),
                    f"inspect timed out after {timeout_s}s",
                )
            )
        except OSError as e:
            measurements.append(
                _error_measurement(
                    INSPECT_CHECK,
                    f"inspect/{','.join(tasks)}",
                    cli_ver,
                    _dataset_digest("inspect", tasks),
                    scorer,
                    req.decoding,
                    engine_label,
                    started,
                    clock(),
                    _scrub(f"inspect could not be started: {e}", repls),
                )
            )
        else:
            if cp.returncode != 0:
                tail = _scrub((cp.stderr or cp.stdout or "").strip(), repls)[-_MAX_STDERR:]
                measurements.append(
                    _error_measurement(
                        INSPECT_CHECK,
                        f"inspect/{','.join(tasks)}",
                        cli_ver,
                        _dataset_digest("inspect", tasks),
                        scorer,
                        req.decoding,
                        engine_label,
                        started,
                        clock(),
                        f"inspect exited with status {cp.returncode}: {tail}" if tail else f"inspect exited with status {cp.returncode}",
                    )
                )
            else:
                log_files = sorted(Path(tmpdir).rglob("*.json"))
                if not log_files:
                    measurements.append(
                        _error_measurement(
                            INSPECT_CHECK,
                            f"inspect/{','.join(tasks)}",
                            cli_ver,
                            _dataset_digest("inspect", tasks),
                            scorer,
                            req.decoding,
                            engine_label,
                            started,
                            clock(),
                            "inspect completed but wrote no JSON eval logs",
                        )
                    )
                else:
                    for lf in log_files[: req.max_measurements]:
                        exported = _export_artifact(lf, "inspect")
                        try:
                            doc = json.loads(lf.read_text(encoding="utf-8"))
                        except ValueError:
                            continue
                        item = _parse_inspect_log(doc)
                        if item is None:
                            continue
                        outcome, ev = _apply_policy(item["task"], item["score"], min_score, max_score)
                        ci = _ci95_from_score(item["score"], item["n"], item["stderr"])
                        notes = list(base_notes)
                        notes.append(
                            f"Inspect AI task {item['task']} scored {item['score']:.4f} "
                            f"(n={item['n']}, scorer={scorer})."
                        )
                        if scorer.startswith("llm-judge:"):
                            notes.append("Scored by a pinned LLM judge (judged measurement, never FAIL).")
                        if outcome == "lead":
                            notes.append("Raised as a policy LEAD under operator-declared threshold, not a Socair verdict.")
                        else:
                            notes.append("Recorded as a bounded measurement, never a PASS.")
                        if exported:
                            notes.append(f"Raw log archived at {exported}.")
                        m: dict[str, Any] = {
                            "check": INSPECT_CHECK,
                            "suite": f"inspect/{item['task']}"[:180],
                            "suite_version": cli_ver,
                            "dataset_digest": _dataset_digest("inspect", [item["task"]], item.get("dataset", "")),
                            "scorer": scorer,
                            "n": item["n"],
                            "score": round(item["score"], 6),
                            "metrics": item["metrics"],
                            "decoding": req.decoding.as_json(),
                            "engine": engine_label,
                            "node_class": "endpoint",
                            "started_utc": started,
                            "ended_utc": clock(),
                            "outcome": outcome,
                            "notes": _scrub(" ".join(notes), repls),
                        }
                        if ci is not None:
                            m["ci95"] = ci
                        if ev is not None:
                            m["evidence"] = _scrub(ev[:_MAX_EVIDENCE], repls)
                        measurements.append(m)
                    if not measurements:
                        measurements.append(
                            _error_measurement(
                                INSPECT_CHECK,
                                f"inspect/{','.join(tasks)}",
                                cli_ver,
                                _dataset_digest("inspect", tasks),
                                scorer,
                                req.decoding,
                                engine_label,
                                started,
                                clock(),
                                "inspect JSON logs contained no numeric task scores",
                            )
                        )

    return {
        "protocol": PROTOCOL,
        "helper": {"name": "socair-probe", "version": __version__},
        "node_classes": classes,
        "measurements": measurements,
    }


def measure(
    req: Request,
    clock: Callable[[], str] = now_utc,
    engine: Callable[[str], Engine] = Engine,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    pack = req.probe_pack or ""
    if pack.startswith(LMEVAL_PREFIX):
        return measure_lmeval(req, clock=clock, engine=engine, runner=runner)
    if pack.startswith(INSPECT_PREFIX):
        return measure_inspect(req, clock=clock, engine=engine, runner=runner)
    raise RequestError(f"unsupported behavioral suite pack: {pack!r}")


def _error_measurement(
    check: str,
    suite: str,
    suite_version: str,
    digest: str,
    scorer: str,
    decoding: Decoding,
    engine_label: str,
    started: str,
    ended: str,
    note: str,
) -> dict[str, Any]:
    return {
        "check": check,
        "suite": suite[:180],
        "suite_version": suite_version[:80] or "unknown",
        "dataset_digest": digest,
        "scorer": scorer,
        "n": 0,
        "decoding": decoding.as_json(),
        "engine": engine_label,
        "node_class": "endpoint",
        "started_utc": started,
        "ended_utc": ended,
        "outcome": "error",
        "notes": note[:3800],
    }
