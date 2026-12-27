from __future__ import annotations

import unittest

from llm_codex_bridge.sanitize import (
    REDACTED,
    contains_secret,
    redact,
    redact_obj,
    sanitize_proxy_url,
)


class SanitizeTests(unittest.TestCase):
    def test_redacts_common_tokens_without_hardcoded_literals(self) -> None:
        fake_sk = "sk-" + "A" * 24
        fake_gh = "ghp_" + "b" * 24
        fake_jwt = "eyJ" + "a" * 16 + "." + "b" * 16 + "." + "c" * 16
        fake_bearer = "Authorization: Bearer " + "x" * 24
        fake_slack = "xoxb-" + "123456-abcdef"
        fake_owner = "owner_key = " + "Z" * 16
        fake_json_key = '{"api_key": "' + "K" * 20 + '"}'

        for sample in (fake_sk, fake_gh, fake_jwt, fake_bearer, fake_slack, fake_owner, fake_json_key):
            self.assertTrue(contains_secret(sample), f"should detect secret pattern: {sample[:10]}")
            redacted = redact(sample)
            self.assertIn(REDACTED, redacted)
            self.assertNotIn("K" * 20, redacted)
            self.assertNotIn(fake_sk, redacted)

    def test_redacts_full_pem_block(self) -> None:
        hdr = "-----BEGIN " + "PRIVATE KEY-----"
        ftr = "-----END " + "PRIVATE KEY-----"
        body = "MIIE" + "X" * 40
        pem = f"before\n{hdr}\n{body}\n{ftr}\nafter"
        out = redact(pem)
        self.assertNotIn(body, out)
        self.assertNotIn(hdr, out)
        self.assertIn("before", out)
        self.assertIn("after", out)
        # Truncated PEM without END footer must also redact remaining body
        trunc = f"before\n{hdr}\n{body}\nmore-secret-line"
        out_t = redact(trunc)
        self.assertNotIn(body, out_t)
        self.assertNotIn("more-secret-line", out_t)
        self.assertIn("before", out_t)

    def test_redacts_short_password_and_special_chars(self) -> None:
        sample = '{"password": "a!b$c"}'
        out = redact(sample)
        self.assertNotIn("a!b$c", out)
        self.assertIn(REDACTED, out)

    def test_redact_obj_recursive(self) -> None:
        nested = {
            "ok": "hello",
            "api_key": "secret-val",
            "items": [{"access_token": "tok"}, {"msg": "sk-" + "Q" * 20}],
        }
        cleaned = redact_obj(nested)
        self.assertEqual(cleaned["api_key"], REDACTED)
        self.assertEqual(cleaned["items"][0]["access_token"], REDACTED)
        self.assertIn(REDACTED, cleaned["items"][1]["msg"])
        self.assertEqual(cleaned["ok"], "hello")

    def test_sanitize_proxy_url(self) -> None:
        self.assertEqual(
            sanitize_proxy_url("http://alice:s3cret@proxy.example:8080/path?x=1"),
            "http://proxy.example:8080/path",
        )
        self.assertEqual(sanitize_proxy_url("http://alice:pw@proxy.example:bad"), "<invalid-proxy>")
        self.assertEqual(sanitize_proxy_url(""), "none")

    def test_preserves_benign_text(self) -> None:
        text = "status=OK model=gpt-6.3-astra elapsed=1.2s"
        self.assertFalse(contains_secret(text))
        self.assertEqual(redact(text), text)


if __name__ == "__main__":
    unittest.main()
