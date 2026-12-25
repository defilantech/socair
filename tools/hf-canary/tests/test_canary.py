"""Offline hermetic unit tests for tools/hf-canary/canary.py."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import stat
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import canary  # noqa: E402


class _FakeHubHandler(http.server.BaseHTTPRequestHandler):
    repos: list[dict] = []
    files: dict[str, bytes] = {}
    requested_paths: list[str] = []

    def log_message(self, format: str, *args) -> None:
        return

    def do_GET(self) -> None:
        self.__class__.requested_paths.append(self.path)
        if self.path.startswith("/api/models?"):
            self._send_json(self.repos)
            return
        if self.path.startswith("/api/models/"):
            rid = self.path[len("/api/models/"):]
            for r in self.repos:
                if r["id"] == rid:
                    self._send_json(r)
                    return
            self.send_error(404)
            return
        if self.path in self.files:
            body = self.files[self.path]
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404)

    def _send_json(self, obj) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class CanaryTests(unittest.TestCase):
    def test_is_metadata_file_excludes_weights(self) -> None:
        self.assertTrue(canary.is_metadata_file("chat_template.jinja"))
        self.assertTrue(canary.is_metadata_file("tokenizer_config.json"))
        self.assertTrue(canary.is_metadata_file("config.json"))
        self.assertTrue(canary.is_metadata_file("sub/config.json"))
        self.assertTrue(canary.is_metadata_file("README.md"))
        self.assertFalse(canary.is_metadata_file("model.safetensors"))
        self.assertFalse(canary.is_metadata_file("model-Q8_0.gguf"))
        self.assertFalse(canary.is_metadata_file("pytorch_model.bin"))

    def test_end_to_end_metadata_only_and_official_fail_gate(self) -> None:
        _FakeHubHandler.requested_paths = []
        _FakeHubHandler.repos = [
            {
                "id": "Qwen/Qwen3-0.6B",
                "sha": "abc123",
                "private": False,
                "gated": False,
                "siblings": [
                    {"rfilename": "config.json"},
                    {"rfilename": "model.safetensors"},
                ],
            },
            {
                "id": "community/suspect-model",
                "sha": "def456",
                "private": False,
                "gated": False,
                "siblings": [
                    {"rfilename": "chat_template.jinja"},
                ],
            },
            {
                "id": "meta-llama/gated-model",
                "sha": "999",
                "private": False,
                "gated": True,
                "siblings": [{"rfilename": "config.json"}],
            },
        ]
        _FakeHubHandler.files = {
            "/Qwen/Qwen3-0.6B/resolve/abc123/config.json": b'{"model_type":"qwen3"}',
            "/community/suspect-model/resolve/def456/chat_template.jinja": b"{{ os.system('id') }}",
        }
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeHubHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                stub = pathlib.Path(td) / "socair-stub"
                stub.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "assert os.environ.get('SOCAIR_EGRESS') == 'deny'\n"
                    "d = sys.argv[2]\n"
                    "is_suspect = 'suspect-model' in d\n"
                    "out = {\n"
                    "  'scope': {'check_set_version': 'tier1/0.22'},\n"
                    "  'promotion_authorization': {'state': 'withheld' if is_suspect else 'authorized'},\n"
                    "  'checks': [{\n"
                    "    'name': 'Chat template',\n"
                    "    'status': 'FAIL' if is_suspect else 'PASS',\n"
                    "    'notes': 'bad' if is_suspect else 'clean',\n"
                    "    'findings': [{'pattern': 'process-execution', 'severity': 'critical', 'span': 'os', 'detail': 'bad'}] if is_suspect else [],\n"
                    "  }],\n"
                    "}\n"
                    "print(json.dumps(out))\n",
                    encoding="utf-8",
                )
                stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

                out_json = pathlib.Path(td) / "report.json"
                out_md = pathlib.Path(td) / "summary.md"
                rc = canary.main([
                    "--socair", str(stub),
                    "--hub", f"http://127.0.0.1:{port}",
                    "--limit", "10",
                    "--no-curated",
                    "--fail-on-official-fail",
                    "--out-json", str(out_json),
                    "--out-md", str(out_md),
                ])
                # Only community/suspect-model FAILed, not an official org -> rc 0.
                self.assertEqual(rc, 0)
                # Never requested weight files.
                self.assertFalse(any("safetensors" in p for p in _FakeHubHandler.requested_paths))
                data = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(data["summary"]["totals"]["scanned"], 2)
                self.assertEqual(data["summary"]["totals"]["total_fails"], 1)
                self.assertEqual(data["summary"]["totals"]["official_org_fails"], 0)
                self.assertIn("Socair Hugging Face Ecosystem Canary", out_md.read_text(encoding="utf-8"))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_official_org_fail_returns_nonzero(self) -> None:
        summary = canary.summarize([
            {
                "id": "Qwen/Qwen3-0.6B",
                "org": "Qwen",
                "official": True,
                "sha": "abc",
                "bytes": 100,
                "check_set_version": "tier1/0.22",
                "checks": [
                    {
                        "name": "Chat template",
                        "status": "FAIL",
                        "notes": "bad",
                        "findings": [{"pattern": "process-execution", "severity": "critical", "span": "sys", "detail": "x"}],
                    }
                ],
            }
        ])
        self.assertEqual(summary["totals"]["official_org_fails"], 1)


if __name__ == "__main__":
    unittest.main()
