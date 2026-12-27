#!/usr/bin/env python3
"""Weekly multi-dtype real-checkpoint weight smoke canary for Socair (#378).

Downloads a curated set of small, real checkpoints spanning safetensors
(F32/F16/BF16), GGUF (Q4_K_M/Q8_0), ONNX, and OpenVINO IR one model at a time,
scans each offline with `socair scan` (SOCAIR_EGRESS=deny), immediately removes
each downloaded checkpoint to keep runner disk usage small, and writes a JSON
report plus a Markdown compatibility scoreboard.

Standard library only so it stays out of the Go build.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_HUB = "https://huggingface.co"
WEIGHT_LEAD_PATTERNS = frozenset({"weight-printable-run", "weight-embedded-payload"})


def load_corpus(path: pathlib.Path) -> list[dict[str, Any]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    models = doc.get("models")
    if not isinstance(models, list) or not models:
        raise ValueError(f"{path}: missing non-empty models list")
    for entry in models:
        for req in ("id", "repo", "format", "dtypes", "files", "max_mb"):
            if req not in entry:
                raise ValueError(f"{path}: model entry missing {req!r}")
        if not isinstance(entry["files"], list) or not entry["files"]:
            raise ValueError(f"{path}: model {entry['id']!r} has empty files list")
        if int(entry["max_mb"]) <= 0:
            raise ValueError(f"{path}: model {entry['id']!r} max_mb must be positive")
    return models


def _request(url: str, token: str | None = None, method: str = "GET") -> urllib.request.Request:
    req = urllib.request.Request(url, method=method)
    req.add_header("User-Agent", "socair-weight-canary/1.0")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    return req


def resolve_commit(hub: str, repo: str, token: str | None) -> str:
    url = f"{hub.rstrip('/')}/api/models/{urllib.parse.quote(repo, safe='/')}"
    with urllib.request.urlopen(_request(url, token=token), timeout=30) as resp:
        doc = json.loads(resp.read().decode("utf-8"))
    sha = doc.get("sha")
    if not isinstance(sha, str) or not sha:
        raise RuntimeError(f"could not resolve commit sha for {repo}")
    return sha


def download_file(
    hub: str,
    repo: str,
    rev: str,
    rel_path: str,
    dest: pathlib.Path,
    max_bytes: int,
    token: str | None,
) -> int:
    url = f"{hub.rstrip('/')}/{urllib.parse.quote(repo, safe='/')}/resolve/{urllib.parse.quote(rev, safe='')}/{urllib.parse.quote(rel_path, safe='/')}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with urllib.request.urlopen(_request(url, token=token), timeout=120) as resp:
        content_len = resp.headers.get("Content-Length")
        if content_len and content_len.isdigit() and int(content_len) > max_bytes:
            raise RuntimeError(f"{rel_path} size {int(content_len)} exceeds cap {max_bytes} bytes")
        with dest.open("wb") as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise RuntimeError(f"{rel_path} exceeded cap {max_bytes} bytes during download")
                out.write(chunk)
    return written


def scan_directory(socair_bin: str, target_dir: pathlib.Path, timeout_s: int = 600) -> dict[str, Any]:
    env = dict(os.environ)
    env["SOCAIR_EGRESS"] = "deny"
    t0 = time.monotonic()
    cp = subprocess.run(
        [socair_bin, "scan", str(target_dir)],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        env=env,
    )
    elapsed = round(time.monotonic() - t0, 2)
    if cp.returncode != 0:
        return {
            "ok": False,
            "elapsed_s": elapsed,
            "error": (cp.stderr or cp.stdout or f"exit {cp.returncode}").strip()[-400:],
            "fails": [],
            "leads": [],
            "weight_leads": [],
            "promotion_state": "error",
        }
    doc = json.loads(cp.stdout)
    fails: list[dict[str, str]] = []
    leads: list[dict[str, str]] = []
    weight_leads: list[dict[str, str]] = []
    for row in doc.get("checks") or []:
        status = row.get("status", "")
        row_name = row.get("name", "")
        findings = row.get("findings") or []
        if status == "FAIL":
            if findings:
                for f in findings:
                    fails.append({"row": row_name, "pattern": str(f.get("pattern", "")), "detail": str(f.get("detail", ""))[:200]})
            else:
                fails.append({"row": row_name, "pattern": "", "detail": str(row.get("notes", ""))[:200]})
        elif status == "LEAD":
            for f in findings:
                pat = str(f.get("pattern", ""))
                item = {"row": row_name, "pattern": pat, "detail": str(f.get("detail", ""))[:200]}
                leads.append(item)
                if pat in WEIGHT_LEAD_PATTERNS:
                    weight_leads.append(item)
            if not findings:
                leads.append({"row": row_name, "pattern": "", "detail": str(row.get("notes", ""))[:200]})
    return {
        "ok": True,
        "elapsed_s": elapsed,
        "check_set_version": (doc.get("scope") or {}).get("check_set_version", ""),
        "promotion_state": (doc.get("promotion_authorization") or {}).get("state", ""),
        "fails": fails,
        "leads": leads,
        "weight_leads": weight_leads,
        "error": "",
    }


def has_regression(entries: list[dict[str, Any]]) -> list[str]:
    regressions: list[str] = []
    for r in entries:
        mid = r["id"]
        if not r.get("ok"):
            regressions.append(f"{mid}: scan/download error: {r.get('error', 'unknown')}")
            continue
        if r.get("expect_no_fail", True) and r.get("fails"):
            pats = ", ".join(f"{f['row']}:{f['pattern']}" for f in r["fails"])
            regressions.append(f"{mid}: unexpected FAIL ({pats})")
        if r.get("expect_no_weight_lead", True) and r.get("weight_leads"):
            pats = ", ".join(f"{f['row']}:{f['pattern']}" for f in r["weight_leads"])
            regressions.append(f"{mid}: unexpected weight LEAD ({pats})")
    return regressions


def render_markdown(results: list[dict[str, Any]], regressions: list[str], generated_utc: str) -> str:
    lines = [
        "# Socair Weekly Multi-Dtype Weight Corpus Scoreboard",
        "",
        f"Generated: `{generated_utc}`",
        "",
        "| Model | Format | Dtypes | Commit | State | FAILs | Weight LEADs | Time |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        commit = (r.get("commit") or "")[:10] or "-"
        dtypes = ", ".join(r.get("dtypes") or [])
        state = r.get("promotion_state", "error") if r.get("ok") else "ERROR"
        fails = len(r.get("fails") or [])
        wleads = len(r.get("weight_leads") or [])
        elapsed = f"{r.get('elapsed_s', 0):.1f}s"
        lines.append(f"| `{r['repo']}` | {r['format']} | {dtypes} | `{commit}` | `{state}` | {fails} | {wleads} | {elapsed} |")
    lines.append("")
    if regressions:
        lines.append("## Regressions Detected")
        lines.append("")
        for reg in regressions:
            lines.append(f"- {reg}")
    else:
        lines.append("All curated real-world checkpoints passed with zero unexpected FAILs and zero weight-byte LEADs.")
    lines.append("")
    return "\n".join(lines)


def run_corpus(
    socair_bin: str,
    corpus_path: pathlib.Path,
    hub: str = DEFAULT_HUB,
    token: str | None = None,
    only_ids: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    models = load_corpus(corpus_path)
    if only_ids:
        models = [m for m in models if m["id"] in only_ids]
    results: list[dict[str, Any]] = []
    for entry in models:
        max_bytes = int(entry["max_mb"]) * 1024 * 1024
        tmp = pathlib.Path(tempfile.mkdtemp(prefix=f"socair-wc-{entry['id']}-"))
        try:
            commit = resolve_commit(hub, entry["repo"], token)
            total_bytes = 0
            for rel in entry["files"]:
                remaining = max_bytes - total_bytes
                if remaining <= 0:
                    raise RuntimeError(f"total download size exceeded {entry['max_mb']} MiB cap")
                total_bytes += download_file(hub, entry["repo"], commit, rel, tmp / rel, remaining, token)
            res = scan_directory(socair_bin, tmp)
            res.update(
                {
                    "id": entry["id"],
                    "repo": entry["repo"],
                    "format": entry["format"],
                    "dtypes": entry["dtypes"],
                    "commit": commit,
                    "downloaded_bytes": total_bytes,
                    "expect_no_fail": bool(entry.get("expect_no_fail", True)),
                    "expect_no_weight_lead": bool(entry.get("expect_no_weight_lead", True)),
                }
            )
            results.append(res)
        except Exception as exc:  # noqa: BLE001 - report per-model failure cleanly
            results.append(
                {
                    "id": entry["id"],
                    "repo": entry["repo"],
                    "format": entry["format"],
                    "dtypes": entry["dtypes"],
                    "commit": "",
                    "ok": False,
                    "elapsed_s": 0.0,
                    "error": str(exc)[:400],
                    "fails": [],
                    "leads": [],
                    "weight_leads": [],
                    "promotion_state": "error",
                    "expect_no_fail": bool(entry.get("expect_no_fail", True)),
                    "expect_no_weight_lead": bool(entry.get("expect_no_weight_lead", True)),
                }
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return results, has_regression(results)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run Socair weekly multi-dtype weight corpus canary")
    ap.add_argument("--socair", required=True, help="Path to socair binary")
    ap.add_argument("--corpus", default=str(pathlib.Path(__file__).with_name("corpus.json")), help="Path to corpus.json")
    ap.add_argument("--hub", default=os.environ.get("SOCAIR_HF_ENDPOINT", DEFAULT_HUB))
    ap.add_argument("--only", default="", help="Optional comma-separated subset of model IDs")
    ap.add_argument("--out-json", default="", help="Write JSON report to path")
    ap.add_argument("--out-md", default="", help="Write Markdown scoreboard to path")
    ap.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if any regression is detected")
    args = ap.parse_args(argv)

    token = os.environ.get("HF_TOKEN") or None
    only = {s.strip() for s in args.only.split(",") if s.strip()} if args.only else None
    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    results, regressions = run_corpus(args.socair, pathlib.Path(args.corpus), hub=args.hub, token=token, only_ids=only)
    summary = {"generated_utc": generated, "results": results, "regressions": regressions}
    md = render_markdown(results, regressions, generated)

    if args.out_json:
        pathlib.Path(args.out_json).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        pathlib.Path(args.out_md).write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)

    if args.fail_on_regression and regressions:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
