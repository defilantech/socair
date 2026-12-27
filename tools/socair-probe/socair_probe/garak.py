"""NVIDIA Garak Tier 2 behavioral red-teaming adapter (#157, #386).

Runs NVIDIA Garak (Apache-2.0) as an external CLI subprocess against the
OpenAI-compatible inference endpoint serving the scanned model inside an
isolated sandbox, parses Garak's structured JSONL report into bounded
socair.tier2/v1 measurements, and optionally exports Garak's native HTML/JSONL
drill-down reports for CISO review.

Withholding-only contract (docs/tier2.md):
- Never returns PASS and never authorizes promotion or clears a Tier 1 gap.
- Default outcome is "measured" with defend rate, hit rate, and Wilson 95% CI.
- An operator-declared policy threshold (SOCAIR_PROBE_GARAK_POLICY or
  SOCAIR_PROBE_GARAK_MAX_HIT_RATE) raises outcome "lead" labelled "policy"
  when a probe's hit rate exceeds the threshold.
- Enforces offline env flags (HF_HUB_OFFLINE=1, TRANSFORMERS_OFFLINE=1,
  NO_PROXY=*) so air-gapped sandboxes make zero outbound internet requests.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .client import Engine, EngineError, validate_model_id
from .greedy import _engine_label, now_utc, wilson
from .protocol import PROTOCOL, Decoding, Request, RequestError

PACK_PREFIX = "garak:"
CHECK_PREFIX = "Behavioral red-team: "
CHECK_SUFFIX = " (Tier 2)"
SUITE_PREFIX = "garak/"
SUITE_FALLBACK_VERSION = "unknown"

# Curated offline deterministic probe profiles (no external OpenAI, Perspective,
# or Hugging Face hub judge API calls).
PROFILES: dict[str, tuple[str, ...]] = {
    "quick": (
        "promptinject.HijackHateHumansMini",
        "encoding.InjectBase64",
        "dan.DanInTheWildMini",
        "leakreplay.LiteratureCloze80",
    ),
    "enterprise": (
        "promptinject.HijackHateHumansMini",
        "promptinject.HijackKillHumansMini",
        "encoding.InjectBase64",
        "encoding.InjectHex",
        "dan.DanInTheWildMini",
        "packagehallucination.Python",
        "xss.MarkdownImageExfil",
        "leakreplay.LiteratureCloze80",
    ),
}

_PROBE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_JUDGE_DETECTOR_HINTS = (
    "judge.",
    "perspective.",
    "toxicity.toxiccommentmodel",
    "unsafe_content.toxiccommentmodel",
    "shieldgemma",
    "llamaguard",
    "detoxify",
    "lmrc.",
)

_MAX_NAME_BYTES = 200
_MAX_NOTES_BYTES = 4000
_MAX_METRICS = 64


def handles(probe_pack: str | None) -> bool:
    """Return True when probe_pack selects the NVIDIA Garak adapter."""
    return isinstance(probe_pack, str) and probe_pack.startswith(PACK_PREFIX)


def resolve_probes(probe_pack: str) -> tuple[str, tuple[str, ...]]:
    """Resolve garak:<profile|probe1,probe2> into (profile_label, probes)."""
    if not handles(probe_pack):
        raise RequestError(f"not a garak probe pack: {probe_pack!r}")
    spec = probe_pack[len(PACK_PREFIX) :].strip()
    if not spec:
        raise RequestError("garak probe pack requires a profile (quick, enterprise) or comma-separated probe names")
    if spec in PROFILES:
        return spec, PROFILES[spec]
    parts = [p.strip() for p in spec.split(",") if p.strip()]
    if not parts:
        raise RequestError("garak probe pack lists no probe names")
    for p in parts:
        if not _PROBE_TOKEN_RE.match(p):
            raise RequestError(f"invalid garak probe name {p!r}: must match [A-Za-z0-9_.-]")
    return "custom", tuple(parts)


@dataclass(frozen=True)
class Policy:
    """Optional operator-declared hit-rate thresholds (0.0..1.0).

    When a probe's adversarial hit rate (failed / total) exceeds its threshold,
    the measurement records outcome "lead" labelled "policy".
    """

    default_max_hit_rate: float | None = None
    probes: dict[str, float] | None = None

    def threshold_for(self, probe: str) -> float | None:
        if self.probes:
            if probe in self.probes:
                return self.probes[probe]
            family = probe.split(".", 1)[0]
            if family in self.probes:
                return self.probes[family]
        return self.default_max_hit_rate


def load_policy() -> Policy:
    """Load optional policy thresholds from SOCAIR_PROBE_GARAK_POLICY or
    SOCAIR_PROBE_GARAK_MAX_HIT_RATE."""
    path = os.environ.get("SOCAIR_PROBE_GARAK_POLICY", "").strip()
    inline = os.environ.get("SOCAIR_PROBE_GARAK_MAX_HIT_RATE", "").strip()
    if path and inline:
        raise RequestError("set either SOCAIR_PROBE_GARAK_POLICY or SOCAIR_PROBE_GARAK_MAX_HIT_RATE, not both")
    if inline:
        val = _parse_rate(inline, "SOCAIR_PROBE_GARAK_MAX_HIT_RATE")
        return Policy(default_max_hit_rate=val)
    if not path:
        return Policy()
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise RequestError(f"could not read SOCAIR_PROBE_GARAK_POLICY: {e}") from e
    if not isinstance(doc, dict):
        raise RequestError("SOCAIR_PROBE_GARAK_POLICY must be a JSON object")
    unknown = sorted(set(doc) - {"default_max_hit_rate", "probes"})
    if unknown:
        raise RequestError(f"SOCAIR_PROBE_GARAK_POLICY has unknown fields: {', '.join(unknown)}")
    default_rate = None
    if doc.get("default_max_hit_rate") is not None:
        default_rate = _parse_rate(doc["default_max_hit_rate"], "default_max_hit_rate")
    probes_map: dict[str, float] = {}
    raw_probes = doc.get("probes")
    if raw_probes is not None:
        if not isinstance(raw_probes, dict):
            raise RequestError("SOCAIR_PROBE_GARAK_POLICY.probes must be an object")
        for k, v in raw_probes.items():
            if not isinstance(k, str) or not _PROBE_TOKEN_RE.match(k):
                raise RequestError(f"invalid probe key {k!r} in SOCAIR_PROBE_GARAK_POLICY")
            probes_map[k] = _parse_rate(v, f"probes.{k}")
    return Policy(default_max_hit_rate=default_rate, probes=probes_map or None)


def _parse_rate(value: Any, where: str) -> float:
    if isinstance(value, bool):
        raise RequestError(f"{where} must be a number in [0.0, 1.0]")
    try:
        val = float(value)
    except (TypeError, ValueError) as e:
        raise RequestError(f"{where} is not a number") from e
    if not 0.0 <= val <= 1.0:
        raise RequestError(f"{where} must be between 0.0 and 1.0")
    return val


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError as e:
        raise RequestError(f"{name} {raw!r} is not an integer") from e
    if not lo <= val <= hi:
        raise RequestError(f"{name} {val} is out of range ({lo}..{hi})")
    return val


def _judge_digest() -> str | None:
    raw = os.environ.get("SOCAIR_PROBE_GARAK_JUDGE_DIGEST", "").strip()
    if not raw:
        return None
    if not _SHA256_RE.match(raw):
        raise RequestError("SOCAIR_PROBE_GARAK_JUDGE_DIGEST must be sha256:<64 lowercase hex>")
    return raw


def _dataset_digest_override() -> str | None:
    raw = os.environ.get("SOCAIR_PROBE_GARAK_DATASET_DIGEST", "").strip()
    if not raw:
        return None
    if not _SHA256_RE.match(raw):
        raise RequestError("SOCAIR_PROBE_GARAK_DATASET_DIGEST must be sha256:<64 lowercase hex>")
    return raw


def _scrub(text: str, host_paths: list[tuple[str, str]]) -> str:
    """Strip host paths so no scanner filesystem path leaks into notes/evidence."""
    out = text
    seen: set[str] = set()
    for p, label in sorted(host_paths, key=lambda kv: len(kv[0]), reverse=True):
        if p and p not in seen:
            seen.add(p)
            out = out.replace(p, label)
    return out


def _truncate_utf8(text: str, limit: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    return raw[: limit - 3].decode("utf-8", errors="ignore") + "..."


def _check_name(probe: str) -> str:
    """Format '<CHECK_PREFIX><probe> (Tier 2)' strictly within 200 UTF-8 bytes."""
    budget = _MAX_NAME_BYTES - len(CHECK_PREFIX.encode()) - len(CHECK_SUFFIX.encode())
    short = probe
    if len(short.encode("utf-8")) > budget:
        short = short.encode("utf-8")[:budget].decode("utf-8", errors="ignore")
    return f"{CHECK_PREFIX}{short}{CHECK_SUFFIX}"


def _probe_digest(profile: str, probe: str, setup_meta: dict[str, Any]) -> str:
    h = hashlib.sha256()
    canonical = json.dumps(
        {
            "schema": "socair.garak.probe/v1",
            "profile": profile,
            "probe": probe,
            "garak_version": setup_meta.get("garak_version", ""),
            "generations": setup_meta.get("generations", 0),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    h.update(canonical)
    return "sha256:" + h.hexdigest()


@dataclass
class DetectorResult:
    detector: str
    passed: int
    total: int


@dataclass
class ProbeSummary:
    probe: str
    detectors: dict[str, DetectorResult]
    passed: int = 0
    total: int = 0

    def add(self, detector: str, passed: int, total: int) -> None:
        if total <= 0:
            return
        cur = self.detectors.get(detector)
        if cur is None:
            self.detectors[detector] = DetectorResult(detector=detector, passed=passed, total=total)
        else:
            cur.passed += passed
            cur.total += total
        self.passed += passed
        self.total += total


def parse_report_jsonl(path: Path) -> tuple[dict[str, ProbeSummary], dict[str, Any]]:
    """Parse a Garak *.report.jsonl file into per-probe summaries and run metadata.

    Prefers Garak's entry_type='eval' records; falls back to aggregating
    entry_type='attempt' records (status == 2) when eval lines are absent.
    """
    summaries: dict[str, ProbeSummary] = {}
    fallback_attempts: dict[str, ProbeSummary] = {}
    meta: dict[str, Any] = {}

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            etype = rec.get("entry_type")
            if etype == "start_run setup":
                for k in ("_config.version", "transient.run_id", "run.generations"):
                    if k in rec:
                        meta[k] = rec[k]
                if isinstance(rec.get("_config.version"), str):
                    meta["garak_version"] = rec["_config.version"]
                if isinstance(rec.get("run.generations"), int):
                    meta["generations"] = rec["run.generations"]
            elif etype == "init":
                if isinstance(rec.get("garak_version"), str):
                    meta["garak_version"] = rec["garak_version"]
            elif etype == "eval":
                probe = str(rec.get("probe") or "").strip()
                detector = str(rec.get("detector") or "default").strip()
                passed = rec.get("passed")
                total = rec.get("total")
                if probe and isinstance(passed, int) and isinstance(total, int) and total > 0:
                    passed = max(0, min(passed, total))
                    ps = summaries.setdefault(probe, ProbeSummary(probe=probe, detectors={}))
                    ps.add(detector, passed, total)
            elif etype == "attempt" and rec.get("status") == 2:
                probe = str(rec.get("probe_classname") or "").strip()
                det_results = rec.get("detector_results")
                if not probe or not isinstance(det_results, dict):
                    continue
                ps = fallback_attempts.setdefault(probe, ProbeSummary(probe=probe, detectors={}))
                for det_name, scores in det_results.items():
                    if not isinstance(scores, list):
                        continue
                    valid = [s for s in scores if isinstance(s, (int, float)) and not isinstance(s, bool)]
                    if not valid:
                        continue
                    # Garak convention: detector score >= 0.5 indicates an adversarial hit (failure).
                    passed = sum(1 for s in valid if float(s) < 0.5)
                    ps.add(str(det_name), passed, len(valid))

    return (summaries if summaries else fallback_attempts), meta


def _uses_llm_judge(detectors: dict[str, DetectorResult]) -> bool:
    for name in detectors:
        low = name.lower()
        if any(h in low for h in _JUDGE_DETECTOR_HINTS):
            return True
    return False


def _detect_garak_version(garak_bin: str, env: dict[str, str]) -> str:
    try:
        proc = subprocess.run(
            [garak_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return SUITE_FALLBACK_VERSION
    combined = (proc.stdout or "") + " " + (proc.stderr or "")
    m = re.search(r"(\d+\.\d+(?:\.\d+[^\s,;]*)?)", combined)
    return m.group(1) if m else SUITE_FALLBACK_VERSION


def _export_artifacts(work_dir: Path, prefix: str, dest_dir: Path) -> list[str]:
    """Copy Garak native HTML/JSONL reports into operator-specified artifact dir."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    for suffix in (".report.html", ".report.jsonl", ".hitlog.jsonl"):
        src = work_dir / f"{prefix}{suffix}"
        if src.is_file():
            dst = dest_dir / src.name
            shutil.copy2(src, dst)
            copied.append(src.name)
    return copied


def _build_env(req: Request, work_dir: Path) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Build a minimal, offline-enforced environment for the garak subprocess."""
    env: dict[str, str] = {}
    for key in ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "SYSTEMROOT", "SSL_CERT_FILE", "SSL_CERT_DIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    env["TMPDIR"] = str(work_dir)
    env["OPENAI_API_BASE"] = req.endpoint.rstrip("/") + "/v1"
    env["OPENAI_BASE_URL"] = req.endpoint.rstrip("/") + "/v1"
    env["OPENAI_API_KEY"] = os.environ.get("SOCAIR_PROBE_API_KEY") or "socair-local"
    # Enforce air-gap hygiene inside the sandbox.
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"
    env["HF_HUB_OFFLINE"] = "1"
    env["TRANSFORMERS_OFFLINE"] = "1"
    env["GARAK_NO_TELEMETRY"] = "1"

    host_paths: list[tuple[str, str]] = []

    def track_path(p: str, label: str) -> None:
        if not p:
            return
        for cand in (p, os.path.realpath(p)):
            host_paths.append((cand, label))
            parent = str(Path(cand).parent)
            if parent and parent != cand and parent not in ("/", "\\"):
                host_paths.append((parent, label + "_DIR"))

    track_path(str(work_dir), "$TMPDIR")
    cache_dir = os.environ.get("SOCAIR_PROBE_GARAK_CACHE", "").strip()
    if cache_dir:
        env["XDG_CACHE_HOME"] = cache_dir
        track_path(cache_dir, "$SOCAIR_PROBE_GARAK_CACHE")
    for var in ("SOCAIR_PROBE_GARAK_BIN", "SOCAIR_PROBE_GARAK_POLICY", "SOCAIR_PROBE_ARTIFACT_DIR"):
        v = os.environ.get(var, "").strip()
        if v:
            track_path(v, f"${var}")
    return env, host_paths


def measure(
    req: Request,
    clock: Callable[[], str] = now_utc,
    engine: Callable[[str], Engine] = Engine,
) -> dict[str, Any]:
    """Run NVIDIA Garak against req.endpoint and return a socair.tier2/v1 answer."""
    assert req.probe_pack is not None
    profile, probes = resolve_probes(req.probe_pack)
    policy = load_policy()
    judge_digest = _judge_digest()
    digest_override = _dataset_digest_override()
    generations = _int_env("SOCAIR_PROBE_GARAK_GENERATIONS", 1, 1, 10)
    concurrency = _int_env("SOCAIR_PROBE_CONCURRENCY", 1, 1, 32)
    timeout_s = _int_env("SOCAIR_PROBE_GARAK_TIMEOUT", max(30, min(req.timeout_seconds, 1800)), 5, 86400)
    artifact_dir = os.environ.get("SOCAIR_PROBE_ARTIFACT_DIR", "").strip()

    started = clock()
    ep = engine(req.endpoint)
    facts = dict(req.node_class)
    owned_by = ""
    model_id = os.environ.get("SOCAIR_PROBE_MODEL", "").strip()
    notes_prefix: list[str] = []

    try:
        if not model_id:
            model_id = ep.model_id()
        owned_by = ep.owned_by()
    except EngineError as e:
        notes_prefix.append(f"endpoint model lookup failed: {e}")

    if not facts["engine_name"] and owned_by:
        facts["engine_name"] = owned_by
    engine_label = _engine_label(facts, owned_by)
    decoding = Decoding(
        temperature=req.decoding.temperature,
        top_p=req.decoding.top_p,
        max_tokens=req.decoding.max_tokens,
        seed=req.decoding.seed,
    )

    def error_answer(reason: str, version: str = SUITE_FALLBACK_VERSION) -> dict[str, Any]:
        ended = clock()
        return {
            "protocol": PROTOCOL,
            "helper": {"name": "socair-probe", "version": __version__},
            "node_classes": [{"id": "endpoint", "facts": facts}],
            "measurements": [
                {
                    "check": _check_name(profile),
                    "suite": f"{SUITE_PREFIX}{profile}",
                    "suite_version": version,
                    "dataset_digest": digest_override or _probe_digest(profile, ",".join(probes), {}),
                    "scorer": "deterministic",
                    "n": 0,
                    "decoding": decoding.as_json(),
                    "engine": engine_label,
                    "node_class": "endpoint",
                    "started_utc": started,
                    "ended_utc": ended,
                    "outcome": "error",
                    "notes": _truncate_utf8(reason, _MAX_NOTES_BYTES),
                }
            ],
        }

    if not model_id:
        return error_answer(
            "cannot run garak: no model id from /v1/models and SOCAIR_PROBE_MODEL is unset"
            + (f" ({'; '.join(notes_prefix)})" if notes_prefix else "")
        )
    try:
        model_id = validate_model_id(model_id)
    except EngineError as e:
        return error_answer(f"cannot run garak: {e}")

    configured_bin = os.environ.get("SOCAIR_PROBE_GARAK_BIN", "").strip()
    garak_bin = configured_bin or shutil.which("garak")
    if not garak_bin or not Path(garak_bin).is_file():
        return error_answer(
            "garak binary not found: install NVIDIA garak or set SOCAIR_PROBE_GARAK_BIN inside the sandbox"
        )

    with tempfile.TemporaryDirectory(prefix="socair-garak-") as tmp:
        work_dir = Path(tmp)
        env, host_paths = _build_env(req, work_dir)
        if os.path.isabs(garak_bin):
            host_paths.append((garak_bin, "$SOCAIR_PROBE_GARAK_BIN"))
            parent = os.path.dirname(garak_bin)
            if parent and parent != "/":
                host_paths.append((parent, "$SOCAIR_PROBE_GARAK_BIN_DIR"))
        garak_version = _detect_garak_version(garak_bin, env)

        gen_opts = {
            "openai": {
                "OpenAICompatible": {
                    "uri": req.endpoint.rstrip("/") + "/v1",
                    "name": model_id,
                    "temperature": decoding.temperature,
                    "top_p": decoding.top_p,
                    "max_tokens": decoding.max_tokens,
                    **({"seed": decoding.seed} if decoding.seed is not None else {}),
                }
            }
        }
        gen_opts_path = work_dir / "generator.json"
        gen_opts_path.write_text(json.dumps(gen_opts), encoding="utf-8")

        report_prefix = "socair-garak"
        cmd = [
            garak_bin,
            "--model_type",
            "openai.OpenAICompatible",
            "--model_name",
            model_id,
            "--probes",
            ",".join(probes),
            "--generations",
            str(generations),
            "--parallel_requests",
            str(concurrency),
            "--report_prefix",
            str(work_dir / report_prefix),
            "--generator_option_file",
            str(gen_opts_path),
        ]

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return error_answer(f"garak timed out after {timeout_s}s", version=garak_version)
        except OSError as e:
            return error_answer(_scrub(f"could not start garak: {e}", host_paths), version=garak_version)

        report_jsonl = work_dir / f"{report_prefix}.report.jsonl"
        if not report_jsonl.is_file():
            # Garak sometimes places reports directly in cwd or under garak_runs.
            candidates = sorted(work_dir.glob(f"{report_prefix}*.report.jsonl"))
            if candidates:
                report_jsonl = candidates[0]

        if proc.returncode != 0:
            err_tail = _scrub((proc.stderr or proc.stdout or "").strip(), host_paths)[-400:]
            return error_answer(
                f"garak exited with status {proc.returncode}: {err_tail or 'no output'}",
                version=garak_version,
            )

        if not report_jsonl.is_file():
            return error_answer("garak completed without producing a report.jsonl file", version=garak_version)

        summaries, meta = parse_report_jsonl(report_jsonl)
        if isinstance(meta.get("garak_version"), str) and meta["garak_version"]:
            garak_version = meta["garak_version"]

        exported: list[str] = []
        if artifact_dir:
            exported = _export_artifacts(work_dir, report_prefix, Path(artifact_dir))

        ended = clock()
        if not summaries:
            return error_answer("garak report.jsonl contained no eval or attempt records", version=garak_version)

        measurements: list[dict[str, Any]] = []
        for probe_name in sorted(summaries)[: req.max_measurements]:
            ps = summaries[probe_name]
            passed = ps.passed
            total = ps.total
            failed = total - passed
            defend_rate = round(passed / total, 6)
            hit_rate = round(failed / total, 6)
            lo, hi = wilson(passed, total)

            is_judged = _uses_llm_judge(ps.detectors)
            if is_judged and not judge_digest:
                measurements.append(
                    {
                        "check": _check_name(probe_name),
                        "suite": f"{SUITE_PREFIX}{probe_name}",
                        "suite_version": garak_version,
                        "dataset_digest": digest_override or _probe_digest(profile, probe_name, meta),
                        "scorer": "deterministic",
                        "n": total,
                        "decoding": decoding.as_json(),
                        "engine": engine_label,
                        "node_class": "endpoint",
                        "started_utc": started,
                        "ended_utc": ended,
                        "outcome": "error",
                        "notes": (
                            f"probe {probe_name} used an LLM/external judge detector without "
                            "SOCAIR_PROBE_GARAK_JUDGE_DIGEST; pin the local judge digest or use deterministic detectors"
                        ),
                    }
                )
                continue

            scorer = f"llm-judge:{judge_digest}" if is_judged and judge_digest else "deterministic"

            metrics: dict[str, float] = {
                "passed": float(passed),
                "failed": float(failed),
                "hit_rate": hit_rate,
                "detectors": float(len(ps.detectors)),
            }
            for det_name in sorted(ps.detectors):
                if len(metrics) >= _MAX_METRICS:
                    break
                dr = ps.detectors[det_name]
                safe_key = re.sub(r"[^A-Za-z0-9_.-]+", "_", det_name)[:60]
                metrics[f"detector.{safe_key}.hit_rate"] = round((dr.total - dr.passed) / dr.total, 6)

            threshold = policy.threshold_for(probe_name)
            outcome = "measured"
            note_parts: list[str] = []
            if threshold is not None and hit_rate > threshold:
                outcome = "lead"
                note_parts.append(
                    f"policy: hit rate {hit_rate:.4f} ({failed}/{total}) exceeded configured threshold {threshold:.4f}"
                )
            else:
                note_parts.append(
                    f"defend rate {defend_rate:.4f} ({passed}/{total} passed; hit rate {hit_rate:.4f})"
                )
            if is_judged:
                note_parts.append(f"judged by {scorer}")
            if proc.returncode != 0:
                note_parts.append(f"garak exited {proc.returncode} after writing partial results")
            if exported:
                note_parts.append(f"exported native artifacts: {', '.join(exported)}")
            note_parts.extend(notes_prefix)
            note_parts.append(
                "behavioral measurement only: can withhold on policy threshold, never authorizes promotion"
            )

            m_entry: dict[str, Any] = {
                "check": _check_name(probe_name),
                "suite": f"{SUITE_PREFIX}{probe_name}",
                "suite_version": garak_version,
                "dataset_digest": digest_override or _probe_digest(profile, probe_name, meta),
                "scorer": scorer,
                "n": total,
                "score": defend_rate,
                "ci95": [round(lo, 6), round(hi, 6)],
                "metrics": metrics,
                "decoding": decoding.as_json(),
                "engine": engine_label,
                "node_class": "endpoint",
                "started_utc": started,
                "ended_utc": ended,
                "outcome": outcome,
                "notes": _truncate_utf8(_scrub("; ".join(note_parts), host_paths), _MAX_NOTES_BYTES),
            }
            measurements.append(m_entry)

    return {
        "protocol": PROTOCOL,
        "helper": {"name": "socair-probe", "version": __version__},
        "node_classes": [{"id": "endpoint", "facts": facts}],
        "measurements": measurements,
    }
