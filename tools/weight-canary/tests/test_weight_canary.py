"""Hermetic unit and falsification tests for tools/weight-canary (#378)."""

from __future__ import annotations

import json
import pathlib
import stat
import tempfile
import unittest

import weight_canary


class WeightCanaryTests(unittest.TestCase):
    def test_shipped_corpus_manifest_validates(self) -> None:
        corpus = pathlib.Path(__file__).resolve().parent.parent / "corpus.json"
        models = weight_canary.load_corpus(corpus)
        self.assertGreaterEqual(len(models), 5)
        formats = {m["format"] for m in models}
        self.assertTrue({"safetensors", "gguf", "onnx", "openvino"}.issubset(formats))
        ids = [m["id"] for m in models]
        self.assertEqual(len(ids), len(set(ids)))

    def test_scan_directory_parses_clean_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_socair = pathlib.Path(td) / "socair"
            fake_socair.write_text(
                "#!/bin/sh\n"
                'cat <<EOF\n'
                '{"scope":{"check_set_version":"tier1/0.24"},'
                '"promotion_authorization":{"state":"authorized"},'
                '"checks":[{"name":"File inventory and payloads","status":"PASS"}]}\n'
                'EOF\n',
                encoding="utf-8",
            )
            fake_socair.chmod(fake_socair.stat().st_mode | stat.S_IEXEC)
            res = weight_canary.scan_directory(str(fake_socair), pathlib.Path(td))
            self.assertTrue(res["ok"])
            self.assertEqual(res["promotion_state"], "authorized")
            self.assertEqual(res["fails"], [])
            self.assertEqual(res["weight_leads"], [])

    def test_regression_falsification_catches_fail_and_weight_lead(self) -> None:
        clean = {
            "id": "clean-bf16",
            "repo": "org/clean",
            "format": "safetensors",
            "dtypes": ["BF16"],
            "ok": True,
            "fails": [],
            "weight_leads": [],
            "expect_no_fail": True,
            "expect_no_weight_lead": True,
        }
        self.assertEqual(weight_canary.has_regression([clean]), [])

        bad_fail = dict(clean, id="bad-fail", fails=[{"row": "Format and structure", "pattern": "tensor-size", "detail": "oops"}])
        self.assertEqual(len(weight_canary.has_regression([bad_fail])), 1)

        bad_lead = dict(clean, id="bad-lead", weight_leads=[{"row": "File inventory and payloads", "pattern": "weight-printable-run", "detail": "fp"}])
        self.assertEqual(len(weight_canary.has_regression([bad_lead])), 1)

    def test_markdown_scoreboard_renders_clean_and_regression_rows(self) -> None:
        rows = [
            {
                "id": "qwen3-0.6b-bf16",
                "repo": "Qwen/Qwen3-0.6B",
                "format": "safetensors",
                "dtypes": ["BF16"],
                "commit": "abcdef1234567890",
                "ok": True,
                "promotion_state": "authorized",
                "fails": [],
                "weight_leads": [],
                "elapsed_s": 4.2,
            }
        ]
        md = weight_canary.render_markdown(rows, [], "2026-12-26T00:00:00Z")
        self.assertIn("Qwen/Qwen3-0.6B", md)
        self.assertIn("`authorized`", md)
        self.assertIn("zero unexpected FAILs", md)


if __name__ == "__main__":
    unittest.main()
