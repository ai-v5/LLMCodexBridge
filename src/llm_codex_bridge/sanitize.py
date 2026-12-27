"""Credential and sensitive-data redaction helpers (zero dependencies)."""

from __future__ import annotations

import re

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"(?i)\b(authorization\s*:\s*)?bearer\s+[A-Za-z0-9_\-\.=+/]{16,}"),
    re.compile(
        r"(?i)(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9_]*_)?("
        r"cookie|set-cookie|authorization|api[_-]?key|access[_-]?token|"
        r"refresh[_-]?token|auth[_-]?token|session[_-]?token|owner[_-]?key|"
        r"storage[_-]?key|webhook[_-]?secret|signing[_-]?secret|password|passwd|"
        r"client[_-]?secret|secret[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.=;/+%]{10,}['\"]?"
    ),
)

REDACTED = "[REDACTED]"


def redact(text: str) -> str:
    """Replace common credential, token, JWT, and private-key patterns."""
    out = text or ""
    for pat in SECRET_PATTERNS:
        out = pat.sub(REDACTED, out)
    return out


def contains_secret(text: str) -> bool:
    """Return True if any credential pattern matches the given text."""
    sample = text or ""
    return any(pat.search(sample) for pat in SECRET_PATTERNS)
