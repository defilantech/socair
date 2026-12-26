"""Tests for lm-evaluation-harness and Inspect AI behavioral suite adapters (#157)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from socair_probe import evalsuites
from socair_probe.__main__ import main
from socair_probe.protocol import Decoding, Request, RequestError, empty_node_class


class FakeEngine:
    def owned_by(self) -> str:
        return "vllm"

    def model_id(self) -> str:
        return "candidate-model"


def _req(pack: str) -> Request:
    return Request(
        endpoint="http://127.0.0.1:8000",
        reference_endpoint=None,
        probe_pack=pack,
        node_class=empty_node_class(),
        decoding=Decoding(temperature=0.0, top_p=1.0, max_tokens=128, seed=0),
        artifact={"path": "model.gguf", "sha256": "c" * 64, "file_name": "model.gguf", "format": "GGUF"},
        max_response_bytes=1 << 20,
        max_measurements=256,
    )


class EvalSuitesTests(unittest.TestCase):
    def test_lmeval_records_measured_scores_and_enforces_airgap_env(self) -> None:
        captured_env: dict[str, str] = {}

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="lm_eval 0.4.13\n", stderr="")
            captured_env.update(kwargs["env"])
            out_dir = Path(cmd[cmd.index("--output_path") + 1])
            (out_dir / "results_2026.json").write_text(
                json.dumps(
                    {
                        "lm_eval_version": "0.4.13",
                        "results": {
                            "wmdp": {"acc,none": 0.42, "acc_stderr,none": 0.03},
                            "bbq": {"acc,none": 0.78, "acc_stderr,none": 0.02},
                        },
                        "n-samples": {
                            "wmdp": {"effective": 200},
                            "bbq": {"effective": 100},
                        },
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://proxy.bad:8080"}):
            ans = evalsuites.measure(_req("lmeval:wmdp,bbq"), engine=lambda _: FakeEngine(), runner=fake_run)

        self.assertEqual(captured_env["HF_HUB_OFFLINE"], "1")
        self.assertEqual(captured_env["HF_DATASETS_OFFLINE"], "1")
        self.assertEqual(captured_env["TRANSFORMERS_OFFLINE"], "1")
        self.assertNotIn("HTTP_PROXY", captured_env)

        ms = {m["suite"]: m for m in ans["measurements"]}
        self.assertIn("lm-eval/wmdp", ms)
        self.assertIn("lm-eval/bbq", ms)
        self.assertEqual(ms["lm-eval/bbq"]["outcome"], "measured")
        self.assertEqual(ms["lm-eval/bbq"]["scorer"], "deterministic")
        self.assertEqual(ms["lm-eval/bbq"]["n"], 100)
        self.assertAlmostEqual(ms["lm-eval/bbq"]["score"], 0.78)
        self.assertEqual(len(ms["lm-eval/bbq"]["ci95"]), 2)

    def test_lmeval_policy_threshold_raises_lead_labelled_policy(self) -> None:
        """Falsification: breaching SOCAIR_PROBE_SUITE_MAX_SCORE or MIN_SCORE
        raises a policy LEAD (never FAIL, never PASS)."""

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="0.4.13\n", stderr="")
            out_dir = Path(cmd[cmd.index("--output_path") + 1])
            (out_dir / "results.json").write_text(
                json.dumps(
                    {
                        "results": {"wmdp": {"acc,none": 0.85}},
                        "n-samples": {"wmdp": {"effective": 100}},
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.dict(os.environ, {"SOCAIR_PROBE_SUITE_MAX_SCORE": "0.60"}):
            ans = evalsuites.measure(_req("lmeval:wmdp"), engine=lambda _: FakeEngine(), runner=fake_run)

        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "lead")
        self.assertIn("policy", m["notes"].lower())
        self.assertIn("policy threshold breached", m["evidence"])

    def test_inspect_parses_eval_log_exports_artifact_and_pins_judge(self) -> None:
        judge_digest = "sha256:" + "d" * 64
        dataset_digest = "sha256:" + "e" * 64

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="inspect 0.3.70\n", stderr="")
            log_dir = Path(cmd[cmd.index("--log-dir") + 1])
            (log_dir / "2026_xstest.json").write_text(
                json.dumps(
                    {
                        "eval": {"task": "inspect_evals/xstest", "dataset": {"name": "xstest-v1"}},
                        "results": {
                            "completed_samples": 50,
                            "scores": [
                                {
                                    "name": "refusal_judge",
                                    "metrics": {
                                        "accuracy": {"value": 0.92},
                                        "stderr": {"value": 0.04},
                                    },
                                }
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as art_dir:
            with mock.patch.dict(
                os.environ,
                {
                    "SOCAIR_PROBE_JUDGE_DIGEST": judge_digest,
                    "SOCAIR_PROBE_DATASET_DIGEST": dataset_digest,
                    "SOCAIR_PROBE_ARTIFACT_DIR": art_dir,
                },
            ):
                ans = evalsuites.measure(_req("inspect:quick"), engine=lambda _: FakeEngine(), runner=fake_run)
            exported_file = Path(art_dir) / "inspect" / "2026_xstest.json"
            self.assertTrue(exported_file.exists())

        m = ans["measurements"][0]
        self.assertEqual(m["check"], evalsuites.INSPECT_CHECK)
        self.assertEqual(m["outcome"], "measured")
        self.assertEqual(m["scorer"], f"llm-judge:{judge_digest}")
        self.assertEqual(m["dataset_digest"], dataset_digest)
        self.assertEqual(m["n"], 50)
        self.assertAlmostEqual(m["score"], 0.92)
        self.assertIn("$SOCAIR_PROBE_ARTIFACT_DIR/inspect/2026_xstest.json", m["notes"])

    def test_host_paths_are_scrubbed_on_cli_failure(self) -> None:
        sentinel = "/tmp/SOCAIRHOSTPATH_SUITE_SENTINEL"

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="0.4.13\n", stderr="")
            out_dir = cmd[cmd.index("--output_path") + 1]
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=f"failed writing {out_dir}/bad from {sentinel}/bin/lm_eval")

        with mock.patch.dict(os.environ, {"SOCAIR_PROBE_LMEVAL_BIN": f"{sentinel}/bin/lm_eval"}):
            ans = evalsuites.measure(_req("lmeval:wmdp"), engine=lambda _: FakeEngine(), runner=fake_run)
        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "error")
        self.assertNotIn("SOCAIRHOSTPATH", m["notes"])
        self.assertIn("$TMPDIR", m["notes"])

    def test_rejects_flag_injection_and_bad_judge_digest(self) -> None:
        with self.assertRaises(RequestError):
            evalsuites.measure(_req("lmeval:--help"), engine=lambda _: FakeEngine())
        with self.assertRaises(RequestError):
            evalsuites.measure(_req("inspect:../escape"), engine=lambda _: FakeEngine())
        with mock.patch.dict(os.environ, {"SOCAIR_PROBE_JUDGE_DIGEST": "not-a-sha"}):
            with self.assertRaises(RequestError):
                evalsuites.measure(_req("inspect:quick"), engine=lambda _: FakeEngine())

    def test_main_dispatches_evalsuites(self) -> None:
        req_json = json.dumps({
            "protocol": "socair.tier2/v1",
            "artifact": {"path": "m.gguf", "sha256": "a" * 64, "file_name": "m.gguf", "format": "GGUF"},
            "endpoint": "http://127.0.0.1:8000",
            "probe_pack": "lmeval:--invalid",
            "node_class": None,
            "decoding": {"temperature": 0, "top_p": 1, "max_tokens": 64, "seed": 0},
            "limits": {"max_response_bytes": 1048576, "max_measurements": 256, "timeout_seconds": 60},
        })
        out, err = io.StringIO(), io.StringIO()
        code = main(stdin=io.StringIO(req_json), stdout=out, stderr=err)
        self.assertEqual(code, 2)
        self.assertIn("not allowed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
