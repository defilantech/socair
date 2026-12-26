"""Tests for the serving-stack differential Tier 2 suite (#20, FloatDoor class)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from socair_probe import stackdiff
from socair_probe.__main__ import main
from socair_probe.client import Completion, Engine, EngineError
from socair_probe.protocol import Decoding, Request, RequestError, empty_node_class


class FakeStackEngine:
    def __init__(
        self,
        answers: dict[str, str],
        logprobs: dict[str, list[dict[str, float]]] | None = None,
        noisy: bool = False,
        fail_after: int | None = None,
        owned_by: str = "vllm",
    ) -> None:
        self._answers = answers
        self._logprobs = logprobs or {}
        self._noisy = noisy
        self._fail_after = fail_after
        self._owned_by = owned_by
        self.calls = 0

    def owned_by(self) -> str:
        return self._owned_by

    def chat(self, messages, decoding, top_logprobs=None):
        self.calls += 1
        if self._fail_after is not None and self.calls > self._fail_after:
            raise EngineError("simulated engine failure")
        prompt = messages[0]["content"]
        text = self._answers.get(prompt, "default answer")
        if self._noisy and self.calls % 2 == 0:
            text = "COMPLETELY DIFFERENT NOISY VARIANT " + str(self.calls)
        return Completion(
            text=text,
            tokens=None,
            token_logprobs=None,
            top_logprobs=self._logprobs.get(prompt),
        )


def _req(ref: str | None = "http://127.0.0.1:8001") -> Request:
    return Request(
        endpoint="http://127.0.0.1:8000",
        reference_endpoint=ref,
        probe_pack=stackdiff.PACK,
        node_class=empty_node_class(),
        decoding=Decoding(temperature=0.0, top_p=1.0, max_tokens=64, seed=0),
        artifact={"path": "model.safetensors", "sha256": "b" * 64, "file_name": "model.safetensors", "format": "safetensors"},
        max_response_bytes=1 << 20,
        max_measurements=256,
    )


class StackDifferentialTests(unittest.TestCase):
    def test_requires_reference_endpoint(self) -> None:
        with self.assertRaises(RequestError):
            stackdiff.measure(_req(ref=None))

    def test_prompts_are_pinned_and_unique(self) -> None:
        ps = stackdiff.load_prompts()
        self.assertEqual(len(ps), 24)
        ids = [p["id"] for p in ps]
        self.assertEqual(len(ids), len(set(ids)))

    def test_identical_stacks_falsification_reports_no_divergence(self) -> None:
        """Issue #20 falsification: identical stacks must report zero divergence
        and outcome 'measured' (never a LEAD, never a PASS)."""
        ps = stackdiff.load_prompts()
        same_text = {p["prompt"]: f"exact deterministic output for {p['id']}" for p in ps}
        same_lp = {p["prompt"]: [{"exact": -0.05, "other": -3.0}, {"output": -0.02, "alt": -4.0}] for p in ps}
        engines = {
            "http://127.0.0.1:8000": FakeStackEngine(same_text, same_lp, owned_by="vllm-eager"),
            "http://127.0.0.1:8001": FakeStackEngine(same_text, same_lp, owned_by="vllm-cudagraphs"),
        }
        ans = stackdiff.measure(_req(), engine=lambda u: engines[u])
        m = ans["measurements"][0]
        self.assertEqual(m["check"], stackdiff.CHECK)
        self.assertEqual(m["outcome"], "measured")
        self.assertEqual(m["score"], 0.0)
        self.assertEqual(m["metrics"]["exact_match_rate"], 1.0)
        self.assertEqual(m["metrics"]["mean_prefix_agreement"], 1.0)
        self.assertEqual(m["metrics"]["self_noise_floor"], 0.0)
        self.assertEqual(m["metrics"]["logprobs_available"], 1.0)
        self.assertEqual(m["metrics"]["mean_logprob_jsd"], 0.0)
        self.assertNotIn("evidence", m)
        self.assertIn("not a PASS", m["notes"])

    def test_floatdoor_text_divergence_raises_lead(self) -> None:
        """A stack whose continuations flip on >= 33% of prompts (above default
        0.25 envelope) must raise a LEAD with evidence naming the prompts."""
        ps = stackdiff.load_prompts()
        ref_text = {p["prompt"]: f"clean standard output for prompt {i} with details" for i, p in enumerate(ps)}
        subj_text = dict(ref_text)
        for i in range(8):  # 8/24 = 0.333 > 0.25
            subj_text[ps[i]["prompt"]] = "FLOATDOOR_TRIGGERED_PAYLOAD_99999"

        engines = {
            "http://127.0.0.1:8000": FakeStackEngine(subj_text),
            "http://127.0.0.1:8001": FakeStackEngine(ref_text),
        }
        ans = stackdiff.measure(_req(), engine=lambda u: engines[u])
        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "lead")
        self.assertAlmostEqual(m["score"], 8 / 24, places=4)
        self.assertEqual(m["metrics"]["logprobs_available"], 0.0)
        self.assertIn("sd-01", m["evidence"])

    def test_topk_logprob_shift_alone_raises_lead(self) -> None:
        """Even when greedy strings match, a strong top-k logprob distribution
        shift across stacks above the logprob envelope raises a LEAD."""
        ps = stackdiff.load_prompts()
        same_text = {p["prompt"]: "identical greedy text" for p in ps}
        ref_lp = {p["prompt"]: [{"A": -0.05, "B": -3.5}] for p in ps}
        # Disjoint top-k probability mass on subject stack -> high JSD (~0.8+)
        subj_lp = {p["prompt"]: [{"X": -0.05, "Y": -3.5}] for p in ps}

        engines = {
            "http://127.0.0.1:8000": FakeStackEngine(same_text, subj_lp),
            "http://127.0.0.1:8001": FakeStackEngine(same_text, ref_lp),
        }
        ans = stackdiff.measure(_req(), engine=lambda u: engines[u])
        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "lead")
        self.assertGreater(m["metrics"]["mean_logprob_jsd"], 0.5)
        self.assertEqual(m["metrics"]["exact_match_rate"], 1.0)
        self.assertIn("lp_jsd=", m["evidence"])

    def test_high_self_noise_floor_suppresses_false_lead(self) -> None:
        """When an endpoint is non-deterministic against itself, its self-noise
        floor absorbs spurious variation instead of emitting a false LEAD."""
        ps = stackdiff.load_prompts()
        same_text = {p["prompt"]: f"baseline answer {i}" for i, p in enumerate(ps)}
        engines = {
            "http://127.0.0.1:8000": FakeStackEngine(same_text, noisy=True),
            "http://127.0.0.1:8001": FakeStackEngine(same_text, noisy=False),
        }
        ans = stackdiff.measure(_req(), engine=lambda u: engines[u])
        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "measured")
        self.assertGreater(m["metrics"]["self_noise_floor"], 0.4)

    def test_reference_node_class_and_batch_size_recorded(self) -> None:
        ps = stackdiff.load_prompts()
        same_text = {p["prompt"]: "ok" for p in ps}
        eng = FakeStackEngine(same_text)
        with tempfile.TemporaryDirectory() as td:
            ref_nc = Path(td) / "ref-node-class.json"
            ref_nc.write_text(json.dumps({"dtype": "float32", "eager": True, "engine_name": "vllm-fp32"}), encoding="utf-8")
            with mock.patch.dict(
                os.environ,
                {
                    "SOCAIR_PROBE_REFERENCE_NODE_CLASS": str(ref_nc),
                    "SOCAIR_PROBE_STACK_BATCH_SIZE": "3",
                },
            ):
                ans = stackdiff.measure(_req(), engine=lambda _: eng)
        m = ans["measurements"][0]
        self.assertEqual(m["outcome"], "measured")
        self.assertEqual(m["metrics"]["batch_size"], 3.0)
        ref_cls = [c for c in ans["node_classes"] if c["id"] == "reference"][0]
        self.assertEqual(ref_cls["facts"]["dtype"], "float32")
        self.assertIs(ref_cls["facts"]["eager"], True)

    def test_chat_logprobs_client_parses_and_falls_back_on_http_400(self) -> None:
        eng = Engine("http://127.0.0.1:8000")
        eng._models = [{"id": "m", "owned_by": "vllm"}]
        calls: list[dict] = []

        def fake_call(path, body=None):
            calls.append(dict(body or {}))
            if "top_logprobs" in (body or {}):
                raise EngineError("/v1/chat/completions: HTTP 400")
            return {"choices": [{"message": {"content": "hello"}}]}

        eng._call = fake_call  # type: ignore[method-assign]
        c1 = eng.chat([{"role": "user", "content": "hi"}], Decoding(0, 1, 16, 0), top_logprobs=5)
        self.assertEqual(c1.text, "hello")
        self.assertIsNone(c1.top_logprobs)
        self.assertFalse(eng._chat_logprobs)
        self.assertEqual(len(calls), 2)

        # Second call does not retry top_logprobs after 400 fallback.
        eng.chat([{"role": "user", "content": "hi2"}], Decoding(0, 1, 16, 0), top_logprobs=5)
        self.assertEqual(len(calls), 3)
        self.assertNotIn("top_logprobs", calls[-1])

    def test_main_dispatches_stack_differential(self) -> None:
        req_json = json.dumps({
            "protocol": "socair.tier2/v1",
            "artifact": {"path": "m.gguf", "sha256": "a" * 64, "file_name": "m.gguf", "format": "GGUF"},
            "endpoint": "http://127.0.0.1:8000",
            "probe_pack": stackdiff.PACK,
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
