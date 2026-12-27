from __future__ import annotations

import unittest

from llm_codex_bridge.tui_dot import (
    extract_latest_dot_reply,
    is_completion_confirmed,
    strip_tui_noise,
)


class TuiDotTests(unittest.TestCase):
    def test_strip_tui_noise_removes_ansi_and_blocks(self) -> None:
        raw = "\x1b[32mhello\x1b[0m \u2588\u2580 world\r\n"
        self.assertEqual(strip_tui_noise(raw), "hello  world")

    def test_extract_latest_dot_reply_ignores_prior_history(self) -> None:
        screen = "\n".join([
            "    14:00 you │ old private question",
            "    14:01 dot │ old private answer",
            "    16:12 you │ UNIQUE_MARKER_123 review repo",
            "    16:13 dot │ 1. First finding",
            "2. Second finding",
            "idle · ctrl+/ to switch",
        ])
        reply = extract_latest_dot_reply(screen, marker="UNIQUE_MARKER_123")
        self.assertIn("1. First finding", reply)
        self.assertIn("2. Second finding", reply)
        self.assertNotIn("old private", reply)
        self.assertNotIn("idle ·", reply)

    def test_extract_latest_dot_reply_fails_closed_when_marker_missing(self) -> None:
        screen = "\n".join([
            "    14:00 you │ old question",
            "    14:01 dot │ old answer",
        ])
        self.assertEqual(extract_latest_dot_reply(screen, marker="dot-req-deadbeef"), "")
        self.assertEqual(extract_latest_dot_reply(screen, marker=""), "")

    def test_is_completion_confirmed_rejects_stale_idle(self) -> None:
        stale = "\n".join([
            "Dot · idle",
            "    16:35 you │ [dot-req-abc12345] review",
            "    16:35 dot │ working on it",
        ])
        self.assertFalse(is_completion_confirmed(stale, "dot-req-abc12345", "working on it"))

        still_working = "\n".join([
            "    16:35 you │ [dot-req-abc12345] review",
            "    16:35 dot │ ack",
            "Dot · idle",
            "Dot · working",
        ])
        self.assertFalse(is_completion_confirmed(still_working, "dot-req-abc12345", "ack"))

        done = "\n".join([
            "    16:35 you │ [dot-req-abc12345] review",
            "    16:35 dot │ PASS",
            "Dot · idle",
        ])
        self.assertTrue(is_completion_confirmed(done, "dot-req-abc12345", "PASS"))


if __name__ == "__main__":
    unittest.main()
