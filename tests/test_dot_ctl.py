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


class _FlakyBridgeHandler(BaseHTTPRequestHandler):
    attempts = 0

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass

    def do_POST(self) -> None:  # noqa: N802
        type(self).attempts += 1
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if type(self).attempts == 1:
            raw = json.dumps({"error": "temporary overload"}).encode("utf-8")
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        raw = json.dumps({"id": "ok-2", "choices": [{"message": {"content": "retried-ok"}}]}).encode("utf-8")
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

    def test_chat_retries_on_503_then_succeeds(self) -> None:
        _FlakyBridgeHandler.attempts = 0
        server = HTTPServer(("127.0.0.1", 0), _FlakyBridgeHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                out_file = Path(td) / "retry_reply.json"
                with patch.object(dot_ctl.time, "sleep"):
                    rc = dot_ctl.main([
                        "chat",
                        "--api-url",
                        f"http://127.0.0.1:{port}",
                        "--prompt",
                        "ping",
                        "--net-retries",
                        "2",
                        "--allow-non-idempotent-retry",
                        "--output",
                        str(out_file),
                    ])
                self.assertEqual(rc, 0)
                self.assertEqual(_FlakyBridgeHandler.attempts, 2)
                data = json.loads(out_file.read_text(encoding="utf-8"))
                self.assertEqual(data["choices"][0]["message"]["content"], "retried-ok")
        finally:
            server.shutdown()
            server.server_close()

    def test_sanitize_endpoint_for_log_strips_secrets(self) -> None:
        raw = "https://alice:s3cret@bridge.example:8443/v1/chat/completions?token=abc123#frag"
        cleaned = dot_ctl.sanitize_endpoint_for_log(raw)
        self.assertEqual(cleaned, "https://bridge.example:8443/v1/chat/completions")
        self.assertNotIn("alice", cleaned)
        self.assertNotIn("s3cret", cleaned)
        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("frag", cleaned)
        malformed = "https://alice:s3cret@bridge.example:badport/path?token=xyz"
        self.assertEqual(dot_ctl.sanitize_endpoint_for_log(malformed), "<invalid-url>")

    def test_chat_defaults_to_zero_retries_for_post_safety(self) -> None:
        ap = dot_ctl.build_parser()
        args = ap.parse_args(["chat", "--prompt", "hi"])
        self.assertEqual(args.net_retries, 0)

    def test_read_until_deadline_aborts_slow_stream(self) -> None:
        class _SlowStream:
            def __init__(self) -> None:
                self.calls = 0

            def read(self, _n: int) -> bytes:
                self.calls += 1
                dot_ctl.time.sleep(0.08)
                return b"x"

        deadline = dot_ctl.time.monotonic() + 0.15
        with self.assertRaises(TimeoutError):
            dot_ctl._read_until_deadline(_SlowStream(), deadline)

    def test_read_until_deadline_rejects_oversized_response(self) -> None:
        class _BigStream:
            def read1(self, n: int) -> bytes:
                return b"a" * n

        with self.assertRaises(ValueError):
            dot_ctl._read_until_deadline(_BigStream(), dot_ctl.time.monotonic() + 5.0, max_bytes=16)

    def test_http_json_aborts_slow_drip_http_response(self) -> None:
        class _DripHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "100")
                self.end_headers()
                try:
                    for _ in range(20):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        dot_ctl.time.sleep(0.08)
                except OSError:
                    return

        server = HTTPServer(("127.0.0.1", 0), _DripHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            t0 = dot_ctl.time.monotonic()
            status, data, _ = dot_ctl._http_json(
                "POST",
                f"http://127.0.0.1:{port}/v1/chat/completions",
                payload={"messages": []},
                timeout=5,
                total_timeout=0.35,
                net_retries=0,
            )
            elapsed = dot_ctl.time.monotonic() - t0
            self.assertEqual(status, 0)
            self.assertIn("error", data)
            self.assertLess(elapsed, 1.5)
        finally:
            server.shutdown()
            server.server_close()

    def test_http_json_rejects_truncated_content_length(self) -> None:
        class _TruncatedHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "100")
                self.end_headers()
                self.wfile.write(b'{"partial":')
                self.wfile.flush()

        server = HTTPServer(("127.0.0.1", 0), _TruncatedHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            status, data, _ = dot_ctl._http_json(
                "POST",
                f"http://127.0.0.1:{port}/v1/chat/completions",
                payload={"messages": []},
                timeout=3,
                total_timeout=5,
                net_retries=0,
            )
            self.assertEqual(status, 0)
            self.assertIn("error", data)
        finally:
            server.shutdown()
            server.server_close()

    def test_read_until_deadline_enforces_per_read_timeout(self) -> None:
        seen_timeouts: list[float] = []

        class _FakeSock:
            def settimeout(self, t: float) -> None:
                seen_timeouts.append(t)

        class _FakeResp:
            _sock = _FakeSock()
            length = 0

            def read1(self, _n: int) -> bytes:
                return b""

        dot_ctl._read_until_deadline(
            _FakeResp(),
            dot_ctl.time.monotonic() + 180.0,
            per_read_timeout=5.0,
        )
        self.assertTrue(seen_timeouts)
        self.assertLessEqual(seen_timeouts[0], 5.0)

    def test_http_json_aborts_slow_drip_http_headers(self) -> None:
        class _SlowHeaderHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                try:
                    self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                    self.wfile.flush()
                    for i in range(25):
                        self.wfile.write(f"X-Pad-{i}: a\r\n".encode("ascii"))
                        self.wfile.flush()
                        dot_ctl.time.sleep(0.08)
                    self.wfile.write(b"Content-Length: 2\r\n\r\n{}")
                    self.wfile.flush()
                except OSError:
                    return

        server = HTTPServer(("127.0.0.1", 0), _SlowHeaderHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            t0 = dot_ctl.time.monotonic()
            status, data, _ = dot_ctl._http_json(
                "POST",
                f"http://127.0.0.1:{port}/v1/chat/completions",
                payload={"messages": []},
                timeout=5,
                total_timeout=0.35,
                net_retries=0,
            )
            elapsed = dot_ctl.time.monotonic() - t0
            self.assertEqual(status, 0)
            self.assertIn("error", data)
            self.assertLess(elapsed, 1.0)
        finally:
            server.shutdown()
            server.server_close()

    def test_http_json_aborts_slow_chunk_size_line(self) -> None:
        class _SlowChunkHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                try:
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                    )
                    self.wfile.flush()
                    for _ in range(25):
                        self.wfile.write(b"0")
                        self.wfile.flush()
                        dot_ctl.time.sleep(0.08)
                except OSError:
                    return

        server = HTTPServer(("127.0.0.1", 0), _SlowChunkHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            t0 = dot_ctl.time.monotonic()
            status, data, _ = dot_ctl._http_json(
                "POST",
                f"http://127.0.0.1:{port}/v1/chat/completions",
                payload={"messages": []},
                timeout=5,
                total_timeout=0.35,
                net_retries=0,
            )
            elapsed = dot_ctl.time.monotonic() - t0
            self.assertEqual(status, 0)
            self.assertIn("error", data)
            self.assertLess(elapsed, 1.0)
        finally:
            server.shutdown()
            server.server_close()

    def test_is_loopback_strict_hostname(self) -> None:
        self.assertTrue(dot_ctl._is_loopback("http://127.0.0.1:8766/v1"))
        self.assertTrue(dot_ctl._is_loopback("http://localhost:8766"))
        self.assertTrue(dot_ctl._is_loopback("http://[::1]:8766"))
        self.assertFalse(dot_ctl._is_loopback("http://127.0.0.1.evil.example/v1"))
        self.assertFalse(dot_ctl._is_loopback("http://localhost.evil.example/v1"))

    def test_redirect_handler_blocks_cross_origin_auth_and_downgrade(self) -> None:
        import urllib.error
        import urllib.request

        h = dot_ctl._SafeRedirectHandler()
        req = urllib.request.Request(
            "https://api.example/v1/chat",
            headers={"Authorization": "Bearer dummy-test"},
        )
        with self.assertRaises(urllib.error.HTTPError):
            h.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
        with self.assertRaises(urllib.error.HTTPError):
            h.redirect_request(req, None, 302, "Found", {}, "http://api.example/v1/chat")

    def test_refuses_bearer_token_over_non_loopback_http(self) -> None:
        status, data, retries = dot_ctl._http_json(
            "POST",
            "http://remote.example/v1/chat/completions",
            payload={"messages": []},
            api_key="dummy-key",
            net_retries=2,
        )
        self.assertEqual(status, 0)
        self.assertEqual(retries, 0)
        self.assertIn("non-loopback HTTP", str(data.get("error", "")))

    def test_chat_refuses_net_retries_without_explicit_opt_in(self) -> None:
        rc = dot_ctl.main([
            "chat",
            "--api-url",
            "http://127.0.0.1:8766",
            "--prompt",
            "ping",
            "--net-retries",
            "2",
        ])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
