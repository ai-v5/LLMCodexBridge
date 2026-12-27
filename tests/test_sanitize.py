from __future__ import annotations

import unittest

from llm_codex_bridge.sanitize import REDACTED, contains_secret, redact


class SanitizeTests(unittest.TestCase):
    def test_redacts_common_tokens_without_hardcoded_literals(self) -> None:
        fake_sk = "sk-" + "A" * 24
        fake_gh = "ghp_" + "b" * 24
        fake_jwt = "eyJ" + "a" * 16 + "." + "b" * 16 + "." + "c" * 16
        fake_bearer = "Authorization: Bearer " + "x" * 24
        fake_slack = "xoxb-" + "123456-abcdef"
        fake_owner = "owner_key = " + "Z" * 16

        for sample in (fake_sk, fake_gh, fake_jwt, fake_bearer, fake_slack, fake_owner):
            self.assertTrue(contains_secret(sample), f"should detect secret pattern: {sample[:10]}")
            redacted = redact(sample)
            self.assertIn(REDACTED, redacted)
            self.assertNotIn(sample, redacted)

    def test_preserves_benign_text(self) -> None:
        text = "status=OK model=gpt-6.3-astra elapsed=1.2s"
        self.assertFalse(contains_secret(text))
        self.assertEqual(redact(text), text)


if __name__ == "__main__":
    unittest.main()
