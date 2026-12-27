"""Zero-dependency helper CLI for OpenAI Dots via MCP Events / dots-bridge.

Works with `uezo/dots-bridge` (MIT, https://github.com/uezo/dots-bridge) or any
compatible HTTP + OpenAI-compatible bridge endpoint without hardcoding secrets,
domains, or user credentials.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .proxy import detect_proxy
from .sanitize import contains_secret, redact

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


def _build_opener(proxy: str | None) -> urllib.request.OpenerDirector:
    if proxy:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
    return urllib.request.build_opener()


def _is_loopback(url: str) -> bool:
    low = url.lower()
    return (
        low.startswith("http://127.0.0.1")
        or low.startswith("http://localhost")
        or low.startswith("https://127.0.0.1")
        or low.startswith("https://localhost")
    )


def _http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, object] | None = None,
    api_key: str = "",
    proxy: str | None = None,
    timeout: int = 30,
) -> tuple[int, dict[str, object]]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    effective_proxy = None if _is_loopback(url) else proxy
    opener = _build_opener(effective_proxy)
    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                data = {"raw": redact(raw)}
            return int(resp.status), data
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        try:
            data = json.loads(raw) if raw.strip() else {"error": str(exc.reason)}
        except json.JSONDecodeError:
            data = {"error": redact(raw or str(exc.reason))}
        return int(exc.code), data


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
        "proxy": proxy or "none",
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
    status, data = _http_json(
        "POST",
        endpoint,
        payload=payload,
        api_key=api_key,
        proxy=proxy,
        timeout=args.timeout,
    )
    safe_json = redact(json.dumps(data, ensure_ascii=False, indent=2))
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(safe_json + "\n", encoding="utf-8")
    print(f"STATUS={status} endpoint={endpoint}")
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
    p_chat.add_argument("--timeout", type=int, default=120)
    p_chat.add_argument("--proxy", default="", help="Optional explicit HTTP/HTTPS proxy URL (bypassed for loopback)")
    p_chat.set_defaults(func=cmd_chat)

    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
