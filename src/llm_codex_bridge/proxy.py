"""Dynamic HTTP/HTTPS/SOCKS proxy detection (env vars + Windows WinINet)."""

from __future__ import annotations

import os

try:
    import winreg  # type: ignore
except ImportError:
    winreg = None


def parse_wininet_proxy_server(raw_srv: str) -> str | None:
    """Parse Windows WinINet ProxyServer string into a single proxy URL.

    Handles both simple (`127.0.0.1:<port>`, `http://127.0.0.1:<port>`) and
    multi-scheme (`http=...;https=...;socks=...`) formats.
    """
    srv = (raw_srv or "").strip()
    if not srv:
        return None
    if "=" in srv:
        entries: dict[str, str] = {}
        for part in srv.split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            k, v = part.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if k and v:
                entries[k] = v
        for pref in ("https", "http", "socks", "socks5"):
            if pref in entries:
                val = entries[pref]
                if "://" in val:
                    return val
                scheme = "socks5" if pref.startswith("socks") else "http"
                return f"{scheme}://{val}"
        return None
    return srv if "://" in srv else f"http://{srv}"


def detect_proxy() -> str | None:
    """Detect proxy from standard environment variables or Windows WinINet."""
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        v = os.environ.get(k, "").strip()
        if v:
            return v
    if winreg is not None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ) as key:
                en, _ = winreg.QueryValueEx(key, "ProxyEnable")
                srv, _ = winreg.QueryValueEx(key, "ProxyServer")
                if en and srv:
                    return parse_wininet_proxy_server(str(srv))
        except Exception:
            pass
    return None
