from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from llm_codex_bridge import codex_runner
from llm_codex_bridge.codex_runner import (
    ROLE_PROMPTS,
    build_exec_cmd,
    build_resume_cmd,
    compute_backoff_s,
    count_tool_calls,
    extract_thread_id,
    is_transient_error,
    parse_leg_tokens,
    validate_json_output_if_schema,
)
from llm_codex_bridge.proxy import parse_wininet_proxy_server


class CodexBridgeTests(unittest.TestCase):
    def test_roles_are_generic_and_sanitized(self) -> None:
        expected = {
            "general",
            "architect",
            "reviewer",
            "auditor",
            "red_team",
            "security",
            "spec_writer",
        }
        self.assertEqual(set(ROLE_PROMPTS.keys()), expected)
        for name, prompt in ROLE_PROMPTS.items():
            self.assertTrue(prompt.strip(), f"role {name} prompt must be non-empty")

    def test_parse_wininet_proxy(self) -> None:
        self.assertEqual(parse_wininet_proxy_server("127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertEqual(
            parse_wininet_proxy_server("http=127.0.0.1:8080;https=127.0.0.1:8443;socks=127.0.0.1:1080"),
            "http://127.0.0.1:8443",
        )
        self.assertEqual(
            parse_wininet_proxy_server("socks=127.0.0.1:1080"),
            "socks5://127.0.0.1:1080",
        )
        self.assertIsNone(parse_wininet_proxy_server(""))

    def test_build_exec_and_resume_commands(self) -> None:
        raw_out = Path("/tmp/out.raw")
        exec_cmd = build_exec_cmd(
            "codex",
            model="gpt-6.3-astra",
            effort="high",
            output_raw_path=raw_out,
            service_tier="fast",
            ignore_user_config=True,
            no_read_memories=True,
            no_subagents=True,
            ephemeral=False,
            allow_read_tools=False,
            schema_abs="/tmp/schema.json",
            workdir="/tmp/work",
        )
        self.assertIn("--ignore-user-config", exec_cmd)
        self.assertIn("--no-read-memories", exec_cmd)
        self.assertIn("--no-subagents", exec_cmd)
        self.assertIn("--service-tier", exec_cmd)
        self.assertIn("read-only", exec_cmd)
        self.assertIn("--output-schema", exec_cmd)
        self.assertEqual(exec_cmd[-1], "-")

        res_cmd = build_resume_cmd(
            "codex",
            thread_id="tid-123",
            model="gpt-6.3-astra",
            effort="high",
            output_raw_path=raw_out,
            service_tier="fast",
            ignore_user_config=True,
            allow_read_tools=False,
            schema_abs="/tmp/schema.json",
        )
        self.assertNotIn("--sandbox", res_cmd)
        self.assertNotIn("-C", res_cmd)
        self.assertNotIn("--service-tier", res_cmd)
        self.assertNotIn("--last", res_cmd)
        self.assertIn('service_tier="fast"', res_cmd)
        self.assertIn("--output-schema", res_cmd)
        self.assertEqual(res_cmd[-2:], ["tid-123", "-"])

    def test_event_parsing_and_transient_errors(self) -> None:
        jsonl = "\n".join([
            json.dumps({"type": "thread.started", "thread_id": "thr-abc"}),
            json.dumps({"type": "item.started", "item": {"type": "command_execution"}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 12, "output_tokens": 34}}),
        ])
        self.assertEqual(extract_thread_id(jsonl), "thr-abc")
        self.assertEqual(count_tool_calls(jsonl), 1)
        self.assertEqual(parse_leg_tokens("", jsonl), (12, 34, None))
        self.assertTrue(is_transient_error("HTTP 502 bad gateway"))
        self.assertTrue(is_transient_error("DNS failed to resolve host"))
        self.assertTrue(is_transient_error("ECONNRESET on websocket stream"))
        self.assertTrue(is_transient_error("HTTP 500 internal server error"))
        self.assertTrue(is_transient_error("websocket closed unexpectedly"))
        self.assertTrue(is_transient_error("http2 stream error"))
        self.assertFalse(is_transient_error("websocket handshake completed\nsyntax error"))
        self.assertFalse(is_transient_error("DNS lookup succeeded\npermission denied"))
        self.assertFalse(is_transient_error("HTTP/2 stream initialized\ninvalid argument"))
        self.assertFalse(is_transient_error("rate limit configuration loaded"))
        self.assertFalse(is_transient_error("rate limiting disabled"))
        self.assertTrue(is_transient_error("HTTP error: rate limit exceeded"))
        self.assertFalse(is_transient_error("unsupported websocket configuration"))
        self.assertFalse(is_transient_error("processed 500 items successfully"))
        self.assertFalse(is_transient_error("syntax error in prompt"))
        self.assertFalse(codex_runner.is_definitive_pre_send_error("HTTP 429 rate limit exceeded"))
        self.assertFalse(codex_runner.is_definitive_pre_send_error("TLS handshake failed"))
        self.assertTrue(codex_runner.is_definitive_pre_send_error("ECONNREFUSED"))

    def test_error_tail_redacts_full_pem_before_slicing(self) -> None:
        hdr = "-----BEGIN " + "PRIVATE KEY-----"
        ftr = "-----END " + "PRIVATE KEY-----"
        body = "MIIE" + "Z" * 500
        stderr = f"fatal: {hdr}\n{body}\n{ftr}"
        out_file_path = None
        with tempfile.TemporaryDirectory() as td:
            out_file_path = Path(td) / "out.md"
            with (
                patch.object(codex_runner, "discover_codex_exe", return_value="codex"),
                patch.object(codex_runner, "detect_proxy", return_value=None),
                patch.object(
                    codex_runner,
                    "_run_subprocess_with_cleanup",
                    return_value=MagicMock(returncode=1, stdout="", stderr=stderr),
                ),
                patch("builtins.print") as mock_print,
            ):
                rc = codex_runner.main(["--prompt", "hi", "--output", str(out_file_path), "--net-retries", "2"])
                printed = "\n".join(str(c.args[0]) for c in mock_print.call_args_list)
            self.assertEqual(rc, 1)
            self.assertNotIn("ZZZZZZ", printed)
            self.assertIn("[REDACTED]", printed)

    def test_compute_backoff_exponential_and_capped(self) -> None:
        self.assertEqual(compute_backoff_s(1, base_s=5.0, max_s=30.0, jitter=False), 5.0)
        self.assertEqual(compute_backoff_s(2, base_s=5.0, max_s=30.0, jitter=False), 10.0)
        self.assertEqual(compute_backoff_s(3, base_s=5.0, max_s=30.0, jitter=False), 20.0)
        self.assertEqual(compute_backoff_s(4, base_s=5.0, max_s=30.0, jitter=False), 30.0)
        val = compute_backoff_s(4, base_s=5.0, max_s=30.0, jitter=True)
        self.assertLessEqual(val, 30.0)

    def test_pre_thread_timeout_does_not_retry_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "out.md"
            calls = 0

            def fake_run(cmd, **kwargs):
                nonlocal calls
                calls += 1
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=1, output="", stderr="")

            with (
                patch.object(codex_runner, "discover_codex_exe", return_value="codex"),
                patch.object(codex_runner, "detect_proxy", return_value=None),
                patch.object(codex_runner, "_run_subprocess_with_cleanup", side_effect=fake_run),
            ):
                rc = codex_runner.main([
                    "--prompt", "hi",
                    "--output", str(out_file),
                    "--net-retries", "2",
                    "--auto-resume", "1",
                    "--timeout", "30",
                    "--total-timeout", "120",
                ])
            self.assertEqual(rc, 124)
            self.assertEqual(calls, 1)
            meta = json.loads(out_file.with_suffix(".md.meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["net_retries_used"], 0)

    def test_pre_thread_timeout_retries_when_opted_in(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "out.md"
            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                if len(calls) == 1:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=1, output="", stderr="")
                raw_path = Path(cmd[cmd.index("-o") + 1])
                raw_path.write_text("recovered response", encoding="utf-8")
                return MagicMock(
                    returncode=0,
                    stdout=json.dumps({"type": "thread.started", "thread_id": "t-ok"}),
                    stderr="",
                )

            with (
                patch.object(codex_runner, "discover_codex_exe", return_value="codex"),
                patch.object(codex_runner, "detect_proxy", return_value=None),
                patch.object(codex_runner, "_run_subprocess_with_cleanup", side_effect=fake_run),
                patch.object(codex_runner.time, "sleep"),
            ):
                rc = codex_runner.main([
                    "--prompt", "hi",
                    "--output", str(out_file),
                    "--retry-ambiguous-timeout",
                    "--net-retries", "1",
                    "--auto-resume", "1",
                    "--timeout", "30",
                    "--total-timeout", "120",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 2)
            self.assertNotIn("resume", calls[1])
            self.assertEqual(out_file.read_text(encoding="utf-8"), "recovered response")
            meta = json.loads(out_file.with_suffix(".md.meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["net_retries_used"], 1)

    def test_pre_thread_timeout_does_not_count_retry_when_budget_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "out.md"
            calls = 0

            def fake_run(cmd, **kwargs):
                nonlocal calls
                calls += 1
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=1, output="", stderr="")

            with (
                patch.object(codex_runner, "discover_codex_exe", return_value="codex"),
                patch.object(codex_runner, "detect_proxy", return_value=None),
                patch.object(codex_runner, "_run_subprocess_with_cleanup", side_effect=fake_run),
                patch.object(codex_runner, "compute_backoff_s", return_value=10.0),
            ):
                rc = codex_runner.main([
                    "--prompt", "hi",
                    "--output", str(out_file),
                    "--retry-ambiguous-timeout",
                    "--net-retries", "2",
                    "--auto-resume", "0",
                    "--timeout", "6",
                    "--total-timeout", "8",
                ])
            self.assertEqual(rc, 124)
            self.assertEqual(calls, 1)
            meta = json.loads(out_file.with_suffix(".md.meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["net_retries_used"], 0)

    def test_invalid_schema_triggers_auto_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "verdict.json"
            schema_file = Path(td) / "schema.json"
            schema_file.write_text(json.dumps({"required": ["verdict", "summary"]}), encoding="utf-8")
            calls: list[list[str]] = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                raw_path = Path(cmd[cmd.index("-o") + 1])
                if len(calls) == 1:
                    raw_path.write_text('{"verdict": "PASS"', encoding="utf-8")
                    return MagicMock(
                        returncode=0,
                        stdout=json.dumps({"type": "thread.started", "thread_id": "t-json"}),
                        stderr="",
                    )
                raw_path.write_text('{"verdict": "PASS", "summary": "complete"}', encoding="utf-8")
                return MagicMock(returncode=0, stdout="", stderr="")

            with (
                patch.object(codex_runner, "discover_codex_exe", return_value="codex"),
                patch.object(codex_runner, "detect_proxy", return_value=None),
                patch.object(codex_runner, "_run_subprocess_with_cleanup", side_effect=fake_run),
            ):
                rc = codex_runner.main([
                    "--prompt", "audit",
                    "--output", str(out_file),
                    "--output-schema", str(schema_file),
                    "--auto-resume", "1",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 2)
            self.assertIn("resume", calls[1])
            self.assertIn("t-json", calls[1])
            meta = json.loads(out_file.with_suffix(".json.meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["resumes_used"], 1)
            self.assertTrue(meta["schema_valid"])

    def test_allow_read_tools_keeps_readonly_sandbox(self) -> None:
        cmd = build_exec_cmd(
            "codex",
            model="gpt-6.3-astra",
            effort="high",
            output_raw_path=Path("/tmp/a.raw"),
            service_tier="fast",
            ignore_user_config=True,
            no_read_memories=True,
            no_subagents=True,
            ephemeral=False,
            allow_read_tools=True,
            schema_abs="",
            workdir=None,
        )
        self.assertIn("--sandbox", cmd)
        self.assertIn("read-only", cmd)
        self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", cmd)

    def test_validate_json_output_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "s.json"
            sp.write_text(
                json.dumps({
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["verdict", "summary"],
                    "properties": {
                        "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
                        "summary": {"type": "string"},
                    },
                }),
                encoding="utf-8",
            )
            ok, _ = validate_json_output_if_schema('{"verdict":"PASS","summary":"ok"}', str(sp))
            self.assertTrue(ok)
            bad, err = validate_json_output_if_schema('{"verdict":"PASS"}', str(sp))
            self.assertFalse(bad)
            self.assertIn("summary", err)
            bad_enum, _ = validate_json_output_if_schema('{"verdict":"MAYBE","summary":"ok"}', str(sp))
            self.assertFalse(bad_enum)
            bad_extra, _ = validate_json_output_if_schema('{"verdict":"PASS","summary":"ok","extra":1}', str(sp))
            self.assertFalse(bad_extra)
            bad_file, _ = validate_json_output_if_schema('{"verdict":"PASS","summary":"ok"}', str(Path(td) / "missing.json"))
            self.assertFalse(bad_file)


if __name__ == "__main__":
    unittest.main()
