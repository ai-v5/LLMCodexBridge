from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from llm_codex_bridge import dot_ctl
from llm_codex_bridge.sanitize import REDACTED


class _StubBridgeHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        auth = self.headers.get("Authorization", "")
        secret_leak = "sk-" + "Q" * 24
        resp = {
            "id": "chatcmpl-test",
            "model": body.get("model"),
            "auth_present": bool(auth),
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": f"ack:{body['messages'][0]['content']} leak={secret_leak}",
                    },
                }
            ],
        }
        raw = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class DotCtlTests(unittest.TestCase):
    def test_init_and_check_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "bridge.toml.local"
            rc = dot_ctl.main([
                "init-config",
                "--public-url",
                "https://demo.example",
                "--output",
                str(cfg),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(cfg.is_file())
            self.assertIn("https://demo.example", cfg.read_text(encoding="utf-8"))

            # Placeholder config should pass check-config cleanly and never echo values.
            with patch("builtins.print") as mock_print:
                rc_tpl = dot_ctl.main(["check-config", "--file", str(cfg)])
                printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list)
                self.assertEqual(rc_tpl, 0)
                self.assertNotIn("REPLACE_WITH_LOCAL_API_KEY", printed)

            bad = Path(td) / "bad.env"
            secret = "A" * 24
            bad.write_text(f"DOTS_BRIDGE_API_KEY={secret}\n", encoding="utf-8")
            with patch("builtins.print") as mock_print:
                rc_bad = dot_ctl.main(["check-config", "--file", str(bad)])
                printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list)
                self.assertEqual(rc_bad, 1)
                self.assertNotIn(secret, printed)

    def test_chat_roundtrip_redacts_response_and_bypasses_loopback_proxy(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _StubBridgeHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                out_file = Path(td) / "reply.json"
                with patch.dict(os.environ, {"TEST_DOT_KEY": "dummy-local-key"}, clear=False):
                    rc = dot_ctl.main([
                        "chat",
                        "--api-url",
                        f"http://127.0.0.1:{port}",
                        "--api-key-env",
                        "TEST_DOT_KEY",
                        "--prompt",
                        "hello dot",
                        "--proxy",
                        "http://127.0.0.1:9",
                        "--output",
                        str(out_file),
                    ])
                self.assertEqual(rc, 0)
                data = json.loads(out_file.read_text(encoding="utf-8"))
                self.assertTrue(data["auth_present"])
                content = data["choices"][0]["message"]["content"]
                self.assertIn("ack:hello dot", content)
                self.assertIn(REDACTED, content)
                self.assertNotIn("sk-" + "Q" * 24, content)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
