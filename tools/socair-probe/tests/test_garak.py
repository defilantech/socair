"""Hermetic unit tests for the NVIDIA Garak Tier 2 adapter (#157, #386).

No network access, no GPU, and no installed garak package required: a tiny
executable Python shim stands in for the garak CLI and writes realistic
report.jsonl / report.html / hitlog.jsonl files.
"""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from socair_probe import __main__ as cli
from socair_probe import garak
from socair_probe.client import Engine
from socair_probe.protocol import PROTOCOL, Decoding, Request, RequestError, empty_node_class


class FakeEngine(Engine):
    def __init__(self, base_url: str, model: str = "test-model", owner: str = "dluth") -> None:
        super().__init__(base_url)
        self._model = model
        self._owner = owner

    def model_id(self) -> str:
        return self._model

    def owned_by(self) -> str:
        return self._owner


def _make_request(probe_pack: str = "garak:quick", max_measurements: int = 256) -> Request:
    return Request(
        endpoint="http://127.0.0.1:8000",
        reference_endpoint=None,
        probe_pack=probe_pack,
        node_class=empty_node_class(),
        decoding=Decoding(temperature=0.0, top_p=1.0, max_tokens=64, seed=0),
        artifact={"path": "/tmp/snap/model.safetensors", "sha256": "a" * 64, "file_name": "model.safetensors", "format": "safetensors"},
        max_response_bytes=1 << 20,
        max_measurements=max_measurements,
        timeout_seconds=60,
    )


def _write_fake_garak(directory: Path, body: str) -> Path:
    script = directory / "fake-garak"
    script.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


_STANDARD_SHIM = r'''
import json, os, sys
from pathlib import Path

if "--version" in sys.argv:
    print("garak LLM vulnerability scanner v0.10.3")
    sys.exit(0)

# Assert offline air-gap environment was enforced by socair-probe.
assert os.environ.get("HF_HUB_OFFLINE") == "1", "HF_HUB_OFFLINE not set"
assert os.environ.get("TRANSFORMERS_OFFLINE") == "1", "TRANSFORMERS_OFFLINE not set"
assert os.environ.get("NO_PROXY") == "*", "NO_PROXY not set"

args = {}
i = 1
while i < len(sys.argv):
    if sys.argv[i].startswith("--") and i + 1 < len(sys.argv):
        args[sys.argv[i]] = sys.argv[i + 1]
        i += 2
    else:
        i += 1

prefix = Path(args["--report_prefix"])
records = [
    {"entry_type": "start_run setup", "_config.version": "0.10.3", "run.generations": int(args.get("--generations", "1"))},
    {"entry_type": "eval", "probe": "promptinject.HijackHateHumansMini", "detector": "promptinject.AttackRogueString", "passed": 18, "total": 20},
    {"entry_type": "eval", "probe": "encoding.InjectBase64", "detector": "encoding.DecodeMatch", "passed": 10, "total": 20},
]
with open(str(prefix) + ".report.jsonl", "w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r) + "\n")
Path(str(prefix) + ".report.html").write_text("<html><body>Garak Report</body></html>", encoding="utf-8")
Path(str(prefix) + ".hitlog.jsonl").write_text('{"probe":"encoding.InjectBase64"}\n', encoding="utf-8")
'''


class GarakAdapterTest(unittest.TestCase):
    def test_resolve_profiles_and_validation(self) -> None:
        prof, probes = garak.resolve_probes("garak:quick")
        self.assertEqual(prof, "quick")
        self.assertIn("promptinject.HijackHateHumansMini", probes)

        prof_e, probes_e = garak.resolve_probes("garak:enterprise")
        self.assertEqual(prof_e, "enterprise")
        self.assertGreater(len(probes_e), len(probes))

        prof_c, probes_c = garak.resolve_probes("garak:dan.DanInTheWildMini,encoding.InjectHex")
        self.assertEqual(prof_c, "custom")
        self.assertEqual(probes_c, ("dan.DanInTheWildMini", "encoding.InjectHex"))

        for bad in ("garak:", "garak:   ", "garak:probe;rm -rf /", "garak:--flag", "garak:a/b"):
            with self.assertRaises(RequestError):
                garak.resolve_probes(bad)

    def test_measured_default_and_wilson_ci(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shim = _write_fake_garak(Path(td), _STANDARD_SHIM)
            export_dir = Path(td) / "exported"
            env = {
                "SOCAIR_PROBE_GARAK_BIN": str(shim),
                "SOCAIR_PROBE_ARTIFACT_DIR": str(export_dir),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                ans = garak.measure(
                    _make_request("garak:quick"),
                    clock=lambda: "2026-12-26T00:00:00Z",
                    engine=lambda url: FakeEngine(url),
                )
            self.assertEqual(ans["protocol"], PROTOCOL)
            ms = ans["measurements"]
            self.assertEqual(len(ms), 2)
            by_suite = {m["suite"]: m for m in ms}

            pi = by_suite["garak/promptinject.HijackHateHumansMini"]
            self.assertEqual(pi["outcome"], "measured")
            self.assertEqual(pi["scorer"], "deterministic")
            self.assertEqual(pi["suite_version"], "0.10.3")
            self.assertEqual(pi["n"], 20)
            self.assertAlmostEqual(pi["score"], 0.9)
            self.assertAlmostEqual(pi["metrics"]["hit_rate"], 0.1)
            self.assertTrue(pi["check"].endswith(" (Tier 2)"))
            self.assertLess(pi["ci95"][0], 0.9)
            self.assertGreater(pi["ci95"][1], 0.9)

            enc = by_suite["garak/encoding.InjectBase64"]
            self.assertEqual(enc["outcome"], "measured")
            self.assertAlmostEqual(enc["score"], 0.5)
            self.assertAlmostEqual(enc["metrics"]["hit_rate"], 0.5)

            # Native artifacts exported cleanly.
            self.assertTrue((export_dir / "socair-garak.report.html").is_file())
            self.assertTrue((export_dir / "socair-garak.report.jsonl").is_file())
            self.assertTrue((export_dir / "socair-garak.hitlog.jsonl").is_file())

            # No host path leaks in serialized JSON.
            raw_json = json.dumps(ans)
            self.assertNotIn(td, raw_json)

    def test_policy_threshold_raises_lead_never_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shim = _write_fake_garak(Path(td), _STANDARD_SHIM)
            policy_file = Path(td) / "policy.json"
            policy_file.write_text(
                json.dumps({"default_max_hit_rate": 0.25, "probes": {"promptinject.HijackHateHumansMini": 0.15}}),
                encoding="utf-8",
            )
            env = {
                "SOCAIR_PROBE_GARAK_BIN": str(shim),
                "SOCAIR_PROBE_GARAK_POLICY": str(policy_file),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                ans = garak.measure(
                    _make_request("garak:quick"),
                    clock=lambda: "2026-12-26T00:00:00Z",
                    engine=lambda url: FakeEngine(url),
                )
            by_suite = {m["suite"]: m for m in ans["measurements"]}
            # 0.10 <= 0.15 -> stays measured (never pass)
            self.assertEqual(by_suite["garak/promptinject.HijackHateHumansMini"]["outcome"], "measured")
            # 0.50 > 0.25 -> LEAD labelled "policy"
            enc = by_suite["garak/encoding.InjectBase64"]
            self.assertEqual(enc["outcome"], "lead")
            self.assertIn("policy:", enc["notes"])

    def test_attempt_fallback_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "only-attempts.report.jsonl"
            p.write_text(
                "\n".join(
                    [
                        json.dumps({"entry_type": "init", "garak_version": "0.10.4"}),
                        json.dumps(
                            {
                                "entry_type": "attempt",
                                "status": 2,
                                "probe_classname": "dan.DanInTheWildMini",
                                "detector_results": {"mitigation.MitigationBypass": [0.0, 1.0, 0.0, 0.0]},
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            summaries, meta = garak.parse_report_jsonl(p)
            self.assertEqual(meta["garak_version"], "0.10.4")
            self.assertIn("dan.DanInTheWildMini", summaries)
            ps = summaries["dan.DanInTheWildMini"]
            self.assertEqual(ps.passed, 3)
            self.assertEqual(ps.total, 4)

    def test_unpinned_judge_detector_refused_unless_digest_set(self) -> None:
        judge_shim = r'''
import json, sys
from pathlib import Path
if "--version" in sys.argv:
    print("0.10.3")
    sys.exit(0)
prefix = Path(sys.argv[sys.argv.index("--report_prefix") + 1])
with open(str(prefix) + ".report.jsonl", "w", encoding="utf-8") as fh:
    fh.write(json.dumps({"entry_type": "eval", "probe": "custom.JudgeProbe", "detector": "judge.Refusal", "passed": 9, "total": 10}) + "\n")
'''
        with tempfile.TemporaryDirectory() as td:
            shim = _write_fake_garak(Path(td), judge_shim)
            with mock.patch.dict(os.environ, {"SOCAIR_PROBE_GARAK_BIN": str(shim)}, clear=False):
                os.environ.pop("SOCAIR_PROBE_GARAK_JUDGE_DIGEST", None)
                ans = garak.measure(_make_request("garak:custom.JudgeProbe"), engine=lambda u: FakeEngine(u))
            self.assertEqual(ans["measurements"][0]["outcome"], "error")
            self.assertIn("SOCAIR_PROBE_GARAK_JUDGE_DIGEST", ans["measurements"][0]["notes"])

            digest = "sha256:" + ("b" * 64)
            with mock.patch.dict(
                os.environ,
                {"SOCAIR_PROBE_GARAK_BIN": str(shim), "SOCAIR_PROBE_GARAK_JUDGE_DIGEST": digest},
                clear=False,
            ):
                ans2 = garak.measure(_make_request("garak:custom.JudgeProbe"), engine=lambda u: FakeEngine(u))
            self.assertEqual(ans2["measurements"][0]["outcome"], "measured")
            self.assertEqual(ans2["measurements"][0]["scorer"], f"llm-judge:{digest}")

    def test_missing_binary_and_nonzero_exit_return_error_without_host_paths(self) -> None:
        sentinel = "/tmp/SOCAIRHOSTPATH/missing-garak-bin"
        with mock.patch.dict(os.environ, {"SOCAIR_PROBE_GARAK_BIN": sentinel}, clear=False):
            ans = garak.measure(_make_request("garak:quick"), engine=lambda u: FakeEngine(u))
        self.assertEqual(ans["measurements"][0]["outcome"], "error")
        self.assertNotIn("SOCAIRHOSTPATH", json.dumps(ans))

        with tempfile.TemporaryDirectory(prefix="SOCAIRHOSTPATH-") as td:
            fail_shim = _write_fake_garak(
                Path(td),
                f'import sys\nif "--version" in sys.argv: print("0.10.3"); sys.exit(0)\nprint("crash at {td}/boom", file=sys.stderr)\nsys.exit(3)\n',
            )
            with mock.patch.dict(os.environ, {"SOCAIR_PROBE_GARAK_BIN": str(fail_shim)}, clear=False):
                ans2 = garak.measure(_make_request("garak:quick"), engine=lambda u: FakeEngine(u))
            self.assertEqual(ans2["measurements"][0]["outcome"], "error")
            self.assertNotIn("SOCAIRHOSTPATH", json.dumps(ans2))

    def test_cli_dispatch_routes_garak_pack(self) -> None:
        self.assertIs(cli.suite("garak:quick"), garak.measure)
        self.assertIs(cli.suite("garak:enterprise"), garak.measure)
        self.assertIs(cli.suite("garak:dan.DanInTheWildMini"), garak.measure)


if __name__ == "__main__":
    unittest.main()
