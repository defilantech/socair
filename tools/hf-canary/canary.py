#!/usr/bin/env python3
"""Top-N Hugging Face ecosystem canary for Socair (#378).

Fetches lightweight metadata files (chat templates, tokenizers, configs,
model cards, licenses, checksums) from the top trending and most-downloaded
public Hugging Face repositories plus a curated set of flagship org repos,
then scans each staged directory offline with `socair scan` (SOCAIR_EGRESS=deny).

Standard library only so it stays out of the Go build and runs anywhere.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import datetime as dt
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_HUB = "https://huggingface.co"

# Lightweight metadata files to fetch in metadata-only canary mode.
# Never downloads weight blobs (.safetensors, .gguf, .bin, .pt, .pth, .onnx).
METADATA_FILENAMES = frozenset({
    "chat_template.jinja",
    "chat_template.json",
    "tokenizer_config.json",
    "tokenizer.json",
    "special_tokens_map.json",
    "config.json",
    "model_index.json",
    "generation_config.json",
    "adapter_config.json",
    "preprocessor_config.json",
    "processor_config.json",
    "modules.json",
    "README.md",
    "LICENSE",
    "LICENSE.txt",
    "LICENSE.md",
    "SHA256SUMS",
})

MAX_METADATA_BYTES = 15 * 1024 * 1024  # 15 MiB cap per metadata file

# Curated major model publishers where any hard FAIL indicates either a high-impact
# false positive in Socair or an urgent upstream incident.
OFFICIAL_ORGS = frozenset({
    "meta-llama",
    "Qwen",
    "deepseek-ai",
    "google",
    "mistralai",
    "microsoft",
    "nvidia",
    "allenai",
    "HuggingFaceTB",
    "ibm-granite",
    "openai",
    "stabilityai",
    "black-forest-labs",
    "EleutherAI",
    "tiiuae",
    "CohereLabs",
    "01-ai",
    "zai-org",
    "moonshotai",
    "MiniMaxAI",
    "BAAI",
    "facebook",
    "sentence-transformers",
    "timm",
})

# Flagship repos pinned into every canary run regardless of daily download rank.
CURATED_REPOS = (
    "Qwen/Qwen3-0.6B",
    "Qwen/Qwen2.5-7B-Instruct",
    "deepseek-ai/DeepSeek-R1",
    "deepseek-ai/DeepSeek-V3",
    "HuggingFaceTB/SmolLM2-135M-Instruct",
    "microsoft/Phi-4-mini-instruct",
    "mistralai/Mistral-Small-24B-Instruct-2501",
    "ibm-granite/granite-3.3-2b-instruct",
    "allenai/OLMo-2-0425-1B-Instruct",
    "nvidia/Llama-3.1-Nemotron-Nano-8B-v1",
    "aimlapi/Muse-Glimmer-1.5-30B-Uncensored-Abliterated",
)


def _headers(token: str | None) -> dict[str, str]:
    h = {"User-Agent": "socair-hf-canary/1.0"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _http_get_json(url: str, token: str | None, timeout: float = 20.0) -> Any:
    req = urllib.request.Request(url, headers=_headers(token))
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_download(
    url: str,
    dest: pathlib.Path,
    token: str | None,
    max_bytes: int = MAX_METADATA_BYTES,
    timeout: float = 30.0,
) -> int:
    req = urllib.request.Request(url, headers=_headers(token))
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        cl = resp.headers.get("Content-Length")
        if cl and int(cl) > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte cap ({cl} bytes)")
        dest.parent.mkdir(parents=True, exist_ok=True)
        total = 0
        with open(dest, "wb") as out:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"stream exceeds {max_bytes} byte cap")
                out.write(chunk)
        return total


def is_metadata_file(rfilename: str) -> bool:
    """Return True if rfilename is a lightweight metadata/template file."""
    base = rfilename.rsplit("/", 1)[-1]
    if base in METADATA_FILENAMES:
        return True
    if base.endswith(".jinja") and "/" not in rfilename:
        return True
    return False


def discover_repos(
    hub: str,
    limit: int,
    token: str | None,
    include_curated: bool = True,
) -> list[dict[str, Any]]:
    """Discover public, ungated repos from trending + most-downloaded + curated."""
    seen: dict[str, dict[str, Any]] = {}

    def add_repo(item: dict[str, Any], source: str) -> None:
        rid = item.get("id") or item.get("modelId")
        if not rid or item.get("private") or item.get("gated") or item.get("disabled"):
            return
        if rid not in seen:
            seen[rid] = {
                "id": rid,
                "sha": item.get("sha", ""),
                "siblings": item.get("siblings") or [],
                "source": source,
            }

    # 1. Curated flagship repos
    if include_curated:
        for rid in CURATED_REPOS:
            if len(seen) >= limit:
                break
            url = f"{hub}/api/models/{urllib.parse.quote(rid, safe='/')}"
            try:
                add_repo(_http_get_json(url, token), "curated")
            except Exception:
                continue

    # 2. Split remaining budget between trending and top downloads
    remaining = max(0, limit - len(seen))
    trending_quota = min(remaining, max(20, remaining // 3))
    downloads_quota = remaining

    queries = [
        ("trending", f"{hub}/api/models?sort=trendingScore&direction=-1&limit={min(trending_quota * 2, 500)}&full=true", trending_quota),
        ("downloads", f"{hub}/api/models?sort=downloads&direction=-1&limit={min(downloads_quota * 2, 1000)}&full=true", downloads_quota),
    ]
    for source, url, quota in queries:
        if len(seen) >= limit or quota <= 0:
            break
        try:
            items = _http_get_json(url, token, timeout=30.0)
        except Exception as exc:
            sys.stderr.write(f"warning: failed to list {source} models: {exc}\n")
            continue
        added = 0
        for item in items:
            if len(seen) >= limit or added >= quota:
                break
            before = len(seen)
            add_repo(item, source)
            if len(seen) > before:
                added += 1

    return list(seen.values())[:limit]


def stage_and_scan_repo(
    repo: dict[str, Any],
    socair_bin: str,
    hub: str,
    token: str | None,
    work_root: pathlib.Path,
) -> dict[str, Any]:
    """Download lightweight metadata files for one repo and run `socair scan` offline."""
    rid = repo["id"]
    org = rid.split("/", 1)[0] if "/" in rid else ""
    official = org in OFFICIAL_ORGS
    sha = repo.get("sha") or ""
    siblings = repo.get("siblings") or []

    # If the listing omitted sha or siblings, fetch full model metadata.
    if not sha or not siblings:
        try:
            full = _http_get_json(f"{hub}/api/models/{urllib.parse.quote(rid, safe='/')}", token)
            if full.get("gated") or full.get("private"):
                return {"id": rid, "org": org, "official": official, "skipped": "gated_or_private"}
            sha = full.get("sha") or sha or "main"
            siblings = full.get("siblings") or []
        except Exception as exc:
            return {"id": rid, "org": org, "official": official, "error": f"metadata fetch: {exc}"}

    selected = [s["rfilename"] for s in siblings if is_metadata_file(s.get("rfilename", ""))]
    if not selected:
        return {"id": rid, "org": org, "official": official, "sha": sha, "skipped": "no_metadata_files"}

    safe_dir = rid.replace("/", "__")
    repo_dir = work_root / safe_dir
    if repo_dir.exists():
        shutil.rmtree(repo_dir)
    repo_dir.mkdir(parents=True, exist_ok=True)

    downloaded: list[str] = []
    skipped_files: list[str] = []
    total_bytes = 0
    try:
        for rf in selected:
            # Guard against unexpected path traversal in rfilename
            norm = pathlib.PurePosixPath(rf)
            if norm.is_absolute() or ".." in norm.parts:
                continue
            url = f"{hub}/{urllib.parse.quote(rid, safe='/')}/resolve/{urllib.parse.quote(sha, safe='')}/{urllib.parse.quote(rf, safe='/')}"
            dest = repo_dir / rf
            try:
                total_bytes += _http_download(url, dest, token)
                downloaded.append(rf)
            except Exception as exc:
                skipped_files.append(f"{rf}: {exc}")

        if not downloaded:
            return {
                "id": rid,
                "org": org,
                "official": official,
                "sha": sha,
                "skipped": "no_files_downloaded",
                "skipped_files": skipped_files,
            }

        env = os.environ.copy()
        env["SOCAIR_EGRESS"] = "deny"
        env["SOCAIR_ROOM_CHECK"] = "off"
        proc = subprocess.run(
            [socair_bin, "scan", str(repo_dir)],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        if proc.returncode != 0:
            return {
                "id": rid,
                "org": org,
                "official": official,
                "sha": sha,
                "files": downloaded,
                "error": f"socair exit {proc.returncode}: {proc.stderr.strip()[:400]}",
            }
        doc = json.loads(proc.stdout)
        checks_out = []
        for c in doc.get("checks", []):
            checks_out.append({
                "name": c.get("name", ""),
                "status": c.get("status", ""),
                "notes": (c.get("notes") or "")[:300],
                "findings": [
                    {
                        "pattern": f.get("pattern", ""),
                        "severity": f.get("severity", ""),
                        "span": (f.get("span") or "")[:120],
                        "detail": (f.get("detail") or "")[:240],
                    }
                    for f in (c.get("findings") or [])
                ],
            })
        return {
            "id": rid,
            "org": org,
            "official": official,
            "source": repo.get("source", ""),
            "sha": sha,
            "files": downloaded,
            "bytes": total_bytes,
            "check_set_version": doc.get("scope", {}).get("check_set_version", ""),
            "promotion_state": doc.get("promotion_authorization", {}).get("state", ""),
            "checks": checks_out,
        }
    except Exception as exc:
        return {"id": rid, "org": org, "official": official, "sha": sha, "error": str(exc)}
    finally:
        shutil.rmtree(repo_dir, ignore_errors=True)


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute aggregate metrics, per-check tallies, and FAIL/LEAD breakdowns."""
    scanned = [r for r in results if "checks" in r]
    skipped = [r for r in results if "skipped" in r]
    errors = [r for r in results if "error" in r]

    per_check: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {"PASS": 0, "LEAD": 0, "FAIL": 0, "NOT_TESTED": 0}
    )
    fails: list[dict[str, Any]] = []
    official_fails: list[dict[str, Any]] = []
    lead_patterns: collections.Counter[str] = collections.Counter()
    fail_patterns: collections.Counter[str] = collections.Counter()
    check_set_versions: set[str] = set()

    for r in scanned:
        if r.get("check_set_version"):
            check_set_versions.add(r["check_set_version"])
        for c in r["checks"]:
            st = c["status"]
            per_check[c["name"]][st] = per_check[c["name"]].get(st, 0) + 1
            if st == "FAIL":
                entry = {
                    "repo": r["id"],
                    "sha": r.get("sha", ""),
                    "official": r.get("official", False),
                    "check": c["name"],
                    "notes": c["notes"],
                    "findings": c["findings"],
                }
                fails.append(entry)
                if r.get("official"):
                    official_fails.append(entry)
                if c["findings"]:
                    for f in c["findings"]:
                        fail_patterns[f"{c['name']}:{f['pattern']}"] += 1
                else:
                    fail_patterns[f"{c['name']}:(no-pattern)"] += 1
            elif st == "LEAD":
                if c["findings"]:
                    for f in c["findings"]:
                        lead_patterns[f"{c['name']}:{f['pattern']}"] += 1
                else:
                    note = c.get("notes", "")
                    tag = "(no-pattern)"
                    if "template does not parse:" in note:
                        tag = "parse-error:" + note.split("template does not parse:", 1)[1].split(".")[0].strip()[:48]
                    elif "needs review:" in note:
                        tag = note.split("needs review:", 1)[1].split(":")[0].strip()[:48]
                    elif "tell a loader to import code" in note:
                        tag = "loader-remote-code"
                    lead_patterns[f"{c['name']}:{tag}"] += 1

    return {
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "check_set_versions": sorted(check_set_versions),
        "totals": {
            "discovered": len(results),
            "scanned": len(scanned),
            "skipped": len(skipped),
            "errors": len(errors),
            "total_fails": len(fails),
            "official_org_fails": len(official_fails),
            "total_bytes_downloaded": sum(r.get("bytes", 0) for r in scanned),
        },
        "per_check": dict(sorted(per_check.items())),
        "fail_patterns": dict(fail_patterns.most_common()),
        "lead_patterns": dict(lead_patterns.most_common(25)),
        "official_fails": official_fails,
        "fails": fails,
        "errors": [{"repo": e["id"], "error": e["error"]} for e in errors[:25]],
    }


def render_markdown(summary: dict[str, Any]) -> str:
    """Render a concise Markdown compatibility scoreboard."""
    t = summary["totals"]
    csv = ", ".join(summary["check_set_versions"]) or "unknown"
    mb = t["total_bytes_downloaded"] / (1024 * 1024)
    lines = [
        "# Socair Hugging Face Ecosystem Canary",
        "",
        f"- **Generated (UTC):** `{summary['generated_utc']}`",
        f"- **Check set:** `{csv}`",
        f"- **Repositories scanned:** `{t['scanned']}` (discovered `{t['discovered']}`, skipped `{t['skipped']}`, fetch/scan errors `{t['errors']}`, metadata fetched `{mb:.1f} MiB`)",
        f"- **Hard FAILs (all repos):** `{t['total_fails']}`",
        f"- **Hard FAILs (official orgs):** `{t['official_org_fails']}`",
        "",
        "## Per-check scoreboard",
        "",
        "| Check | PASS | LEAD | FAIL | NOT_TESTED |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, counts in summary["per_check"].items():
        lines.append(
            f"| {name} | {counts.get('PASS', 0)} | {counts.get('LEAD', 0)} | {counts.get('FAIL', 0)} | {counts.get('NOT_TESTED', 0)} |"
        )

    if summary["fails"]:
        lines.extend(["", "## Hard FAIL findings", "", "| Repo | Official | Check | Pattern / Notes |", "|---|---|---|---|"])
        for f in summary["fails"][:50]:
            pats = ", ".join(
                f"`{x['pattern']}` (`{x['span']}`)" if x.get("span") else f"`{x['pattern']}`"
                for x in f.get("findings", [])
            ) or f["notes"][:140]
            lines.append(
                f"| `{f['repo']}` | {'yes' if f['official'] else 'no'} | {f['check']} | {pats.replace('|', '/')} |"
            )

    if summary["lead_patterns"]:
        lines.extend(["", "## Top LEAD patterns", "", "| Check:Pattern | Count |", "|---|---:|"])
        for k, v in list(summary["lead_patterns"].items())[:20]:
            lines.append(f"| `{k}` | {v} |")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run Socair against top Hugging Face model metadata.")
    ap.add_argument("--socair", required=True, help="Path to built socair binary")
    ap.add_argument("--limit", type=int, default=500, help="Number of HF repos to scan (default: 500)")
    ap.add_argument("--workers", type=int, default=8, help="Concurrent fetch/scan workers (default: 8)")
    ap.add_argument("--hub", default=DEFAULT_HUB, help="Hugging Face Hub base URL")
    ap.add_argument("--no-curated", action="store_true", help="Do not prepend curated flagship repos")
    ap.add_argument("--out-json", help="Write full JSON report to this path")
    ap.add_argument("--out-md", help="Write Markdown scoreboard to this path")
    ap.add_argument(
        "--fail-on-official-fail",
        action="store_true",
        help="Exit non-zero if any curated official org repo triggers a hard FAIL",
    )
    args = ap.parse_args(argv)

    token = os.environ.get("HF_TOKEN") or None
    repos = discover_repos(args.hub.rstrip("/"), args.limit, token, include_curated=not args.no_curated)
    if not repos:
        sys.stderr.write("error: discovered 0 repositories\n")
        return 2

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="socair-hf-canary-") as td:
        work_root = pathlib.Path(td)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futs = [
                pool.submit(stage_and_scan_repo, r, args.socair, args.hub.rstrip("/"), token, work_root)
                for r in repos
            ]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())

    results.sort(key=lambda r: r.get("id", ""))
    summary = summarize(results)
    md = render_markdown(summary)

    if args.out_json:
        pathlib.Path(args.out_json).write_text(
            json.dumps({"summary": summary, "results": results}, indent=2) + "\n",
            encoding="utf-8",
        )
    if args.out_md:
        pathlib.Path(args.out_md).write_text(md, encoding="utf-8")

    sys.stdout.write(md)

    if args.fail_on_official_fail and summary["totals"]["official_org_fails"] > 0:
        sys.stderr.write(
            f"FAIL: {summary['totals']['official_org_fails']} hard FAIL(s) on official org repositories\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
