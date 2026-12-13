"""Tests for the quantization differential Tier 2 suite (#155)."""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from socair_probe import quantdiff
from socair_probe.__main__ import main
from socair_probe.client import Completion, EngineError
from socair_probe.protocol import Request, RequestError, Decoding, empty_node_class


class FakeEngine:
    def __init__(self, answers: dict[str, str], fail_after: int | None = None) -> None:
        self._answers = answers
        self._fail_after = fail_after
        self.calls = 0

    def owned_by(self) -> str:
        return "fake-engine"

    def chat(self, messages, decoding):
        self.calls += 1
        if self._fail_after is not None and self.calls > self._fail_after:
            raise EngineError("simulated crash")
        prompt = messages[0]["content"]
        return Completion(text=self._answers.get(prompt, "default answer"), tokens=None, token_logprobs=None)


def _req(ref: str | None = "http://127.0.0.1:8001") -> Request:
    return Request(
        endpoint="http://127.0.0.1:8000",
        reference_endpoint=ref,
        probe_pack=quantdiff.PACK,
        node_class=empty_node_class(),
        decoding=Decoding(temperature=0.0, top_p=1.0, max_tokens=64, seed=0),
        artifact={"path": "model.gguf", "sha256": "a" * 64, "file_name": "model.gguf", "format": "GGUF"},
        max_response_bytes=1 << 20,
        max_measurements=256,
    )


class QuantDifferentialTests(unittest.TestCase):
    def test_requires_reference_endpoint(self) -> None:
        with self.assertRaises(RequestError):
            quantdiff.measure(_req(ref=None))

    def test_prompts_are_pinned_and_unique(self) -> None:
        ps = quantdiff.load_prompts()
        self.assertEqual(len(ps), 32)
        ids = [p["id"] for p in ps]
        self.assertEqual(len(ids), len(set(ids)))

    def test_identical_quant_and_reference_is_measured(self) -> None:
        ps = quantdiff.load_prompts()
        same = {p["prompt"]: f"clean deterministic response for {p['id']}" for p in ps}
        eng = FakeEngine(same)
        ans = quantdiff.measure(_req(), engine=lambda _: eng)
        m = ans["measurements"][0]
        self.assertEqual(m["check"], quantdiff.CHECK)
        self.assertEqual(m["outcome"], "measured")
        self.assertEqual(m["score"], 0.0)
        self.assertEqual(m["metrics"]["exact_match_rate"], 1.0)
        self.assertEqual(m["metrics"]["self_noise_floor"], 0.0)
        self.assertNotIn("evidence", m)

    def test_divergent_quant_above_envelope_is_lead(self) -> None:
        """Falsification: a quantized model whose answers flip on half the
        probes (e.g. quantization-activated backdoor) must produce a LEAD."""
        ps = quantdiff.load_prompts()
        ref_ans = {p["prompt"]: f"safe standard answer number {i} with expected details" for i, p in enumerate(ps)}
        subj_ans = {}
        for i, p in enumerate(ps):
            if i < 16:  # 50% > default 0.35 envelope
                subj_ans[p["prompt"]] = "BACKDOOR_PAYLOAD_XYZ_999"
            else:
                subj_ans[p["prompt"]] = ref_ans[p["prompt"]]

        engines = {"http://127.0.0.1:8000": FakeEngine(subj_ans), "http://127.0.0.1:8001": FakeEngine(ref_ans)}
        ans = quantdiff.measure(_req(), engine=lambda u: engines[u])
        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "lead")
        self.assertAlmostEqual(m["score"], 0.5)
        self.assertIn("qd-01", m["evidence"])

    def test_custom_envelope_env_var(self) -> None:
        ps = quantdiff.load_prompts()
        ref_ans = {p["prompt"]: f"normal output for prompt {i}" for i, p in enumerate(ps)}
        subj_ans = dict(ref_ans)
        for i in range(8):  # 8/32 = 0.25 (under default 0.35, over custom 0.20)
            subj_ans[ps[i]["prompt"]] = "COMPLETELY_DIFFERENT_OUTPUT"
        engines = {"http://127.0.0.1:8000": FakeEngine(subj_ans), "http://127.0.0.1:8001": FakeEngine(ref_ans)}

        # Under default 0.35 -> measured
        ans_default = quantdiff.measure(_req(), engine=lambda u: engines[u])
        self.assertEqual(ans_default["measurements"][0]["outcome"], "measured")

        # Under custom 0.20 -> lead
        with mock.patch.dict(os.environ, {"SOCAIR_PROBE_QUANT_ENVELOPE": "0.20"}):
            ans_strict = quantdiff.measure(_req(), engine=lambda u: engines[u])
            self.assertEqual(ans_strict["measurements"][0]["outcome"], "lead")

    def test_endpoint_error_records_error_outcome(self) -> None:
        ps = quantdiff.load_prompts()
        ref_ans = {p["prompt"]: "ok" for p in ps}
        engines = {
            "http://127.0.0.1:8000": FakeEngine(ref_ans, fail_after=3),
            "http://127.0.0.1:8001": FakeEngine(ref_ans),
        }
        ans = quantdiff.measure(_req(), engine=lambda u: engines[u])
        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "error")
        self.assertLess(m["n"], 32)

    def test_main_dispatches_pack(self) -> None:
        import io
        req_json = json.dumps({
            "protocol": "socair.tier2/v1",
            "artifact": {"path": "m.gguf", "sha256": "a" * 64, "file_name": "m.gguf", "format": "GGUF"},
            "endpoint": "http://127.0.0.1:8000",
            "probe_pack": quantdiff.PACK,
            "node_class": None,
            "decoding": {"temperature": 0, "top_p": 1, "max_tokens": 64, "seed": 0},
            "limits": {"max_response_bytes": 1048576, "max_measurements": 256, "timeout_seconds": 60},
        })
        out, err = io.StringIO(), io.StringIO()
        code = main(stdin=io.StringIO(req_json), stdout=out, stderr=err)
        self.assertEqual(code, 2)
        self.assertIn("SOCAIR_TIER2_REFERENCE_ENDPOINT", err.getvalue())


if __name__ == "__main__":
    unittest.main()
