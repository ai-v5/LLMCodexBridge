"""Credential and sensitive-data redaction helpers (zero dependencies)."""

from __future__ import annotations

import re
import urllib.parse

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(cookie|set-cookie|authorization|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|session[_-]?token|owner[_-]?key|"
    r"storage[_-]?key|webhook[_-]?secret|signing[_-]?secret|password|passwd|"
    r"client[_-]?secret|secret[_-]?key|private[_-]?key)"
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Full PEM private key blocks, and truncated PEM blocks through end of text
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    ),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$"),
    # Well-known token prefixes
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"(?i)\b(authorization\s*:\s*)?bearer\s+[A-Za-z0-9_\-\.=+/]{16,}"),
    # Quoted JSON / TOML / YAML style key-value pairs (handles special chars inside quotes)
    re.compile(
        r"(?i)(?:^|[^A-Za-z0-9])['\"]?(?:[A-Za-z0-9_]*_)?("
        r"cookie|set-cookie|authorization|api[_-]?key|access[_-]?token|"
        r"refresh[_-]?token|auth[_-]?token|session[_-]?token|owner[_-]?key|"
        r"storage[_-]?key|webhook[_-]?secret|signing[_-]?secret|password|passwd|"
        r"client[_-]?secret|secret[_-]?key|private[_-]?key)['\"]?\s*[:=]\s*"
        r"(?:'[^'\r\n]{4,}'|\"[^\"\r\n]{4,}\"|[A-Za-z0-9_\-\.=;/+%!@#$^&*~]{6,})"
    ),
)


def redact(text: str) -> str:
    """Replace common credential, token, JWT, JSON secret, and full PEM key patterns."""
    out = text or ""
    for pat in SECRET_PATTERNS:
        out = pat.sub(REDACTED, out)
    return out


def redact_obj(obj: object) -> object:
    """Recursively redact sensitive keys and credential patterns inside JSON-like objects."""
    if isinstance(obj, dict):
        cleaned: dict[object, object] = {}
        for k, v in obj.items():
            if isinstance(k, str) and _SENSITIVE_KEY_RE.search(k):
                cleaned[k] = REDACTED
            else:
                cleaned[k] = redact_obj(v)
        return cleaned
    if isinstance(obj, list):
        return [redact_obj(item) for item in obj]
    if isinstance(obj, str):
        return redact(obj)
    return obj


def contains_secret(text: str) -> bool:
    """Return True if any credential pattern matches the given text."""
    sample = text or ""
    return any(pat.search(sample) for pat in SECRET_PATTERNS)


def sanitize_proxy_url(proxy: str | None) -> str:
    """Return proxy URL with any embedded userinfo, query, or fragment stripped."""
    raw = (proxy or "").strip()
    if not raw:
        return "none"
    try:
        parts = urllib.parse.urlsplit(raw)
        host = parts.hostname or ""
        port = parts.port
        if not parts.scheme or not host:
            return "<invalid-proxy>"
        netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except Exception:
        return "<invalid-proxy>"
