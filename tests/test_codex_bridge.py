from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from llm_codex_bridge.codex_runner import (
    ROLE_PROMPTS,
    build_exec_cmd,
    build_resume_cmd,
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
        self.assertFalse(is_transient_error("syntax error in prompt"))

    def test_validate_json_output_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "s.json"
            sp.write_text(json.dumps({"required": ["verdict", "summary"]}), encoding="utf-8")
            ok, _ = validate_json_output_if_schema('{"verdict":"PASS","summary":"ok"}', str(sp))
            self.assertTrue(ok)
            bad, err = validate_json_output_if_schema('{"verdict":"PASS"}', str(sp))
            self.assertFalse(bad)
            self.assertIn("summary", err)


if __name__ == "__main__":
    unittest.main()
