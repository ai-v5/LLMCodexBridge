"""Zero-dependency helper CLI for OpenAI Dots via MCP Events / dots-bridge.

Works with `uezo/dots-bridge` (MIT, https://github.com/uezo/dots-bridge) or any
compatible HTTP + OpenAI-compatible bridge endpoint without hardcoding secrets,
domains, or user credentials.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .proxy import detect_proxy
from .sanitize import contains_secret, redact, redact_obj, sanitize_proxy_url

DEFAULT_API_KEY_ENV = "DOTS_BRIDGE_API_KEY"
DEFAULT_OWNER_KEY_ENV = "DOTS_BRIDGE_OWNER_KEY"
DEFAULT_STORAGE_KEY_ENV = "DOTS_BRIDGE_STORAGE_KEY"
DEFAULT_API_URL_ENV = "DOTS_BRIDGE_API_URL"

CONFIG_TEMPLATE = """# Sanitized template for `uezo/dots-bridge` (DO NOT commit real bridge.toml).
# Generate secrets locally and pass them via environment variables:
#   - {owner_key_env}
#   - {api_key_env}
#   - {storage_key_env}

public_url = "{public_url}"
listen_host = "127.0.0.1"
listen_port = {listen_port}
openai_compat_port = {openai_compat_port}
data_dir = ".data"

# Set real values only in your untracked local config or environment variables.
owner_key = "REPLACE_WITH_LOCAL_OWNER_KEY"
api_key = "REPLACE_WITH_LOCAL_API_KEY"
"""


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block cross-origin redirects when requests carry Authorization headers or downgrade HTTPS."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if old.scheme.lower() == "https" and new.scheme.lower() != "https":
            raise urllib.error.HTTPError(newurl, code, "refusing HTTPS-to-HTTP redirect", headers, fp)
        old_origin = (old.scheme.lower(), (old.hostname or "").lower(), old.port)
        new_origin = (new.scheme.lower(), (new.hostname or "").lower(), new.port)
        if old_origin != new_origin and req.has_header("Authorization"):
            raise urllib.error.HTTPError(newurl, code, "refusing cross-origin redirect with Authorization header", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener(proxy: str | None) -> urllib.request.OpenerDirector:
    if proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
            _SafeRedirectHandler(),
        )
    # Explicit empty mapping prevents inheriting OS/environment proxies on loopback calls.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _SafeRedirectHandler(),
    )


def _is_loopback(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").strip().lower()
        if not host:
            return False
        if host == "localhost":
            return True
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _parse_retry_after_header(headers: object, *, max_s: float = 30.0) -> float | None:
    if headers is None:
        return None
    val = None
    getter = getattr(headers, "get", None)
    if callable(getter):
        val = getter("Retry-After")
    if not val:
        return None
    try:
        return min(max_s, max(0.2, float(str(val).strip())))
    except ValueError:
        return None


RETRYABLE_HTTP_STATUS = frozenset({429, 500, 502, 503, 504})


def sanitize_endpoint_for_log(url: str) -> str:
    """Strip userinfo, query string, and fragment before logging an endpoint URL."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
        if not parts.scheme or not host:
            return "<invalid-url>"
        netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        cleaned = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        return redact(cleaned)
    except Exception:
        return "<invalid-url>"


def _set_fp_timeout(fp: object, remaining: float) -> None:
    """Best-effort update of underlying socket timeout to remaining budget."""
    cur = fp
    for _ in range(5):
        sock = getattr(cur, "_sock", None)
        if sock is not None and callable(getattr(sock, "settimeout", None)):
            try:
                sock.settimeout(max(0.05, remaining))
            except OSError:
                pass
            return
        nxt = getattr(cur, "fp", None) or getattr(cur, "raw", None)
        if nxt is None or nxt is cur:
            return
        cur = nxt


def _read_until_deadline(
    fp: object,
    deadline: float,
    *,
    per_read_timeout: float | None = None,
    max_bytes: int = 4 * 1024 * 1024,
) -> bytes:
    """Read response body using single-call reads while enforcing both per-read and total deadlines."""
    chunks: list[bytes] = []
    total = 0
    read_fn = getattr(fp, "read1", None)
    if not callable(read_fn):
        read_fn = getattr(fp, "read", None)
    if not callable(read_fn):
        return b""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("total timeout budget exhausted while reading response")
        sock_timeout = remaining if per_read_timeout is None else min(float(per_read_timeout), remaining)
        _set_fp_timeout(fp, sock_timeout)
        to_read = min(4096, max_bytes - total + 1)
        chunk = read_fn(to_read)
        if not chunk:
            rem_len = getattr(fp, "length", None)
            if isinstance(rem_len, int) and rem_len > 0:
                raise http.client.IncompleteRead(b"".join(chunks), rem_len)
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError("response body exceeds maximum allowed size")
    if time.monotonic() >= deadline:
        raise TimeoutError("total timeout budget exhausted while reading response")
    return b"".join(chunks)


def _safe_read_http_error(
    exc: urllib.error.HTTPError,
    deadline: float,
    *,
    per_read_timeout: float | None = None,
) -> str:
    try:
        if exc.fp:
            return _read_until_deadline(
                exc.fp,
                deadline,
                per_read_timeout=per_read_timeout,
                max_bytes=256 * 1024,
            ).decode("utf-8", errors="replace")
    except Exception:
        return ""
    finally:
        try:
            exc.close()
        except Exception:
            pass
    return ""


def _open_and_read_attempt(
    opener: urllib.request.OpenerDirector,
    req: urllib.request.Request,
    *,
    req_timeout: float,
    per_read_timeout: float,
    deadline: float,
) -> tuple[str, int, str, str, float | None]:
    """Execute one HTTP open+read inside a daemon thread bounded by `deadline`.

    Returns `(kind, status_code, body_text, reason)` where `kind` is one of:
    `"ok"`, `"http_error"`, `"value_error"`, `"transport_error"`.
    """
    result: dict[str, object] = {}
    done = threading.Event()

    def worker() -> None:
        try:
            resp = opener.open(req, timeout=req_timeout)
            try:
                raw = _read_until_deadline(
                    resp,
                    deadline,
                    per_read_timeout=per_read_timeout,
                ).decode("utf-8", errors="replace")
                result["value"] = ("ok", int(resp.status), raw, "", None)
            finally:
                try:
                    resp.close()
                except Exception:
                    pass
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            retry_after = _parse_retry_after_header(exc.headers)
            raw = _safe_read_http_error(exc, deadline, per_read_timeout=per_read_timeout)
            result["value"] = ("http_error", code, raw, str(exc.reason), retry_after)
        except ValueError as exc:
            result["value"] = ("value_error", 0, "", str(exc), None)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            result["value"] = ("transport_error", 0, "", str(exc), None)
        finally:
            done.set()

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    remaining = max(0.0, deadline - time.monotonic())
    if not done.wait(timeout=remaining):
        # Do not call close() on the main thread: BufferedReader may hold its lock
        # inside a blocking worker read. The daemon worker closes the response in finally.
        return ("transport_error", 0, "", "total timeout budget exhausted", None)
    return result.get("value", ("transport_error", 0, "", "request failed", None))  # type: ignore[return-value]


def _http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, object] | None = None,
    api_key: str = "",
    proxy: str | None = None,
    timeout: int = 30,
    total_timeout: int | None = None,
    net_retries: int = 0,
    backoff_base_s: float = 2.0,
) -> tuple[int, dict[str, object], int]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    effective_proxy = None if _is_loopback(url) else proxy
    parsed_url = urllib.parse.urlsplit(url)
    if api_key and parsed_url.scheme.lower() == "http" and not _is_loopback(url):
        return 0, {"error": "refusing to send Bearer token over non-loopback HTTP"}, 0
    opener = _build_opener(effective_proxy)
    retries_used = 0
    deadline = time.monotonic() + (total_timeout if total_timeout is not None else max(timeout, 1) * (net_retries + 1))

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            return 0, {"error": "total timeout budget exhausted"}, retries_used
        req_timeout = min(float(timeout), remaining)
        req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
        kind, code, raw, reason, retry_after = _open_and_read_attempt(
            opener,
            req,
            req_timeout=req_timeout,
            per_read_timeout=float(timeout),
            deadline=deadline,
        )
        if kind == "ok":
            try:
                data = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                data = {"raw": redact(raw)}
            return code, data, retries_used
        if kind == "http_error":
            if code in RETRYABLE_HTTP_STATUS and retries_used < net_retries:
                delay = retry_after if retry_after is not None else min(30.0, backoff_base_s * (2 ** retries_used))
                if deadline - time.monotonic() > delay + 0.1:
                    retries_used += 1
                    time.sleep(delay)
                    continue
            try:
                data = json.loads(raw) if raw.strip() else {"error": reason}
            except json.JSONDecodeError:
                data = {"error": redact(raw or reason)}
            return code, data, retries_used
        if kind == "value_error":
            return 0, {"error": redact(reason)}, retries_used
        if retries_used < net_retries:
            delay = min(30.0, backoff_base_s * (2 ** retries_used))
            if deadline - time.monotonic() > delay + 0.1:
                retries_used += 1
                time.sleep(delay)
                continue
        return 0, {"error": redact(reason)}, retries_used


def cmd_doctor(args: argparse.Namespace) -> int:
    proxy = (args.proxy or "").strip() or detect_proxy()
    py_ok = sys.version_info >= (3, 11)
    dots_bin = shutil.which("dots-bridge")
    cloudflared = shutil.which("cloudflared")
    ngrok = shutil.which("ngrok")
    env_status = {
        DEFAULT_API_URL_ENV: bool(os.environ.get(DEFAULT_API_URL_ENV, "").strip()),
        DEFAULT_API_KEY_ENV: bool(os.environ.get(DEFAULT_API_KEY_ENV, "").strip()),
        DEFAULT_OWNER_KEY_ENV: bool(os.environ.get(DEFAULT_OWNER_KEY_ENV, "").strip()),
        DEFAULT_STORAGE_KEY_ENV: bool(os.environ.get(DEFAULT_STORAGE_KEY_ENV, "").strip()),
    }
    info: dict[str, object] = {
        "status": "OK" if py_ok else "WARN",
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "python_ge_3_11": py_ok,
        "dots_bridge_cli": dots_bin or "not_installed",
        "tunnels": {
            "cloudflared": cloudflared or "not_installed",
            "ngrok": ngrok or "not_installed",
        },
        "proxy": sanitize_proxy_url(proxy),
        "env_present": env_status,
        "notes": [
            "OpenAI Dots MCP Events requires a public HTTPS URL (e.g. cloudflared or ngrok) pointing to local port 8765.",
            "If running behind a local proxy, outbound webhook callbacks from dots-bridge to OpenAI must have HTTP_PROXY/HTTPS_PROXY set.",
            "Never commit bridge.toml, .env, or real API/owner/storage keys.",
        ],
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0 if py_ok else 1


def cmd_init_config(args: argparse.Namespace) -> int:
    public_url = args.public_url.strip().rstrip("/")
    if not public_url.startswith("https://"):
        print("ERROR: --public-url must start with https://", file=sys.stderr)
        return 2
    out_path = Path(args.output)
    if out_path.exists() and not args.force:
        print(f"ERROR: file already exists: {out_path} (pass --force to overwrite)", file=sys.stderr)
        return 2
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = CONFIG_TEMPLATE.format(
        public_url=public_url,
        listen_port=args.listen_port,
        openai_compat_port=args.openai_compat_port,
        owner_key_env=DEFAULT_OWNER_KEY_ENV,
        api_key_env=DEFAULT_API_KEY_ENV,
        storage_key_env=DEFAULT_STORAGE_KEY_ENV,
    )
    out_path.write_text(rendered, encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "OK",
                "output": str(out_path),
                "mcp_endpoint": f"{public_url}/mcp",
                "warning": "Replace placeholder values locally or supply via env vars; do not commit this file.",
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def cmd_check_config(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        print(json.dumps({"status": "ERROR", "error": f"file not found: {path}"}))
        return 1
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[dict[str, object]] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "REPLACE_WITH_" in stripped:
            continue
        if contains_secret(stripped):
            key = stripped.split("=", 1)[0].split(":", 1)[0].strip()
            findings.append({"line": idx, "key": key, "issue": "possible_secret_value"})
    print(
        json.dumps(
            {
                "status": "WARN" if findings else "OK",
                "file": str(path),
                "findings_count": len(findings),
                "findings": findings,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 1 if findings else 0


def cmd_chat(args: argparse.Namespace) -> int:
    api_url = (args.api_url or os.environ.get(DEFAULT_API_URL_ENV, "")).strip().rstrip("/")
    if not api_url:
        print(
            f"ERROR: provide --api-url or set {DEFAULT_API_URL_ENV} (e.g. http://127.0.0.1:8766)",
            file=sys.stderr,
        )
        return 2
    if bool(args.prompt) == bool(args.prompt_file):
        print("ERROR: specify exactly one of --prompt or --prompt-file", file=sys.stderr)
        return 2
    prompt_text = (
        args.prompt
        if args.prompt
        else Path(args.prompt_file).read_text(encoding="utf-8")
    )
    api_key = os.environ.get(args.api_key_env, "").strip()
    proxy = (args.proxy or "").strip() or detect_proxy()
    endpoint = api_url if api_url.endswith("/v1/chat/completions") else f"{api_url}/v1/chat/completions"
    payload = {
        "model": args.model,
        "stream": False,
        "messages": [{"role": "user", "content": prompt_text}],
    }
    if args.net_retries > 0 and not args.allow_non_idempotent_retry:
        print(
            "ERROR: --net-retries > 0 on POST requires --allow-non-idempotent-retry "
            "(confirm your bridge deduplicates retries or accepts duplicate submissions).",
            file=sys.stderr,
        )
        return 2
    status, data, retries_used = _http_json(
        "POST",
        endpoint,
        payload=payload,
        api_key=api_key,
        proxy=proxy,
        timeout=args.timeout,
        total_timeout=args.total_timeout,
        net_retries=args.net_retries,
    )
    safe_json = json.dumps(redact_obj(data), ensure_ascii=False, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(safe_json + "\n", encoding="utf-8")
    print(f"STATUS={status} retries={retries_used} endpoint={sanitize_endpoint_for_log(endpoint)}")
    if not args.output:
        print(safe_json)
    return 0 if 200 <= status < 300 else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="dot-ctl: Sanitized helper CLI for OpenAI Dots MCP Events bridge (uezo/dots-bridge)"
    )
    sub = ap.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Check Python, tunnel CLIs, dots-bridge binary, and proxy")
    p_doc.add_argument("--proxy", default="", help="Optional explicit HTTP/HTTPS proxy URL")
    p_doc.set_defaults(func=cmd_doctor)

    p_init = sub.add_parser("init-config", help="Write a sanitized bridge.toml template (placeholders only)")
    p_init.add_argument("--public-url", required=True, help="Public HTTPS tunnel URL (e.g. https://your-subdomain.example)")
    p_init.add_argument("--output", default="bridge.toml.local", help="Output path (default: bridge.toml.local)")
    p_init.add_argument("--listen-port", type=int, default=8765)
    p_init.add_argument("--openai-compat-port", type=int, default=8766)
    p_init.add_argument("--force", action="store_true", help="Overwrite existing file")
    p_init.set_defaults(func=cmd_init_config)

    p_chk = sub.add_parser("check-config", help="Scan a config/env file for potential secrets (values never printed)")
    p_chk.add_argument("--file", required=True, help="Path to config or env file")
    p_chk.set_defaults(func=cmd_check_config)

    p_chat = sub.add_parser("chat", help="Send a prompt via the bridge's OpenAI-compatible /v1/chat/completions endpoint")
    p_chat.add_argument("--api-url", default="", help=f"Base URL (or set {DEFAULT_API_URL_ENV})")
    p_chat.add_argument("--api-key-env", default=DEFAULT_API_KEY_ENV, help=f"Env var holding API key (default: {DEFAULT_API_KEY_ENV})")
    p_chat.add_argument("--model", default="dot", help="Model name expected by bridge (default: dot)")
    p_chat.add_argument("--prompt", default="", help="Inline prompt text")
    p_chat.add_argument("--prompt-file", default="", help="Path to UTF-8 prompt file")
    p_chat.add_argument("--output", default="", help="Optional output JSON path")
    p_chat.add_argument("--timeout", type=int, default=120, help="Per-attempt socket timeout in seconds (default: 120)")
    p_chat.add_argument("--total-timeout", type=int, default=180, help="Total wall-clock budget across retries in seconds (default: 180)")
    p_chat.add_argument(
        "--net-retries",
        type=int,
        default=0,
        help="Opt-in transient HTTP/network retries for POST (default: 0; requires --allow-non-idempotent-retry)",
    )
    p_chat.add_argument(
        "--allow-non-idempotent-retry",
        action="store_true",
        help="Explicitly allow retrying non-idempotent POST requests when --net-retries > 0",
    )
    p_chat.add_argument("--proxy", default="", help="Optional explicit HTTP/HTTPS proxy URL (bypassed for loopback)")
    p_chat.set_defaults(func=cmd_chat)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
