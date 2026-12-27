"""Experimental Windows ConPTY bridge for invoking OpenAI Dot via Codex TUI `/dot`.

Use `uezo/dots-bridge` (MCP Events Webhook) as the primary official programmatic
route. This helper is an optional, zero-install fallback for interactive Windows
machines where Codex CLI (`--enable tui_dots`) is already signed in.

Safety:
- Auto-discovers `codex.exe` via `CODEX_EXE` / `PATH` / AppX package.
- Auto-discovers proxy via environment variables or Windows WinINet.
- Extracts ONLY the new Dot reply emitted after sending the prompt (never dumps
  unrelated prior conversation history).
- Redacts credentials/secrets before writing or printing output.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import threading
import time
import uuid
from pathlib import Path

from .codex_runner import atomic_write_text, discover_codex_exe
from .proxy import detect_proxy
from .sanitize import redact

ANSI_RE = re.compile(
    r"\x1b\[[0-9;?<>=]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][AB012]|\x1b[=>]|\r"
)
_DOT_LINE_RE = re.compile(r"(?m)^\s*(?:(\d{2}:\d{2})\s+)?dot\s*│(.*)$")
_USER_LINE_RE = re.compile(r"(?m)^\s*(?:\d{2}:\d{2}\s+)?you\s*│")


def strip_tui_noise(text: str) -> str:
    """Strip ANSI escape sequences, control characters, and block-graphic noise."""
    s = ANSI_RE.sub("", text or "")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)
    s = re.sub(r"[\u2580-\u259f]+", "", s)
    lines = [ln.rstrip() for ln in s.splitlines() if ln.strip()]
    return "\n".join(lines)


def is_completion_confirmed(cleaned_output: str, marker: str, reply: str) -> bool:
    """Return True only when an explicit `Dot·idle` appears AFTER `marker` and `reply`
    with no subsequent `Dot·working` status."""
    text = cleaned_output or ""
    if not marker or not reply:
        return False
    m_pos = text.rfind(marker)
    if m_pos == -1:
        return False
    after_marker = text[m_pos + len(marker) :]
    # Anchor on the tail of the extracted reply so any pre-reply idle line is ignored.
    reply_anchor = reply.splitlines()[-1].strip() if reply.splitlines() else reply.strip()
    if reply_anchor:
        r_pos = after_marker.rfind(reply_anchor)
        if r_pos == -1:
            return False
        after_reply = after_marker[r_pos + len(reply_anchor) :]
    else:
        return False
    compact = re.sub(r"\s+", "", after_reply)
    idle_pos = compact.rfind("Dot·idle")
    if idle_pos == -1:
        return False
    working_pos = compact.rfind("Dot·working")
    return idle_pos > working_pos


def extract_latest_dot_reply(cleaned_output: str, marker: str = "") -> str:
    """Extract only the Dot reply strictly following `marker` (fail-closed if missing)."""
    text = cleaned_output or ""
    if not marker:
        return ""
    # Locate marker allowing TUI line-wraps between characters/words
    compact_marker = re.sub(r"\s+", "", marker)
    pos = text.rfind(marker)
    if pos != -1:
        text = text[pos + len(marker) :]
    else:
        # Build a whitespace-tolerant regex for wrapped terminal text
        flex = r"\s*".join(re.escape(ch) for ch in compact_marker)
        m_list = list(re.finditer(flex, text))
        if not m_list:
            return ""
        text = text[m_list[-1].end() :]
    matches = list(_DOT_LINE_RE.finditer(text))
    if not matches:
        return ""
    start = matches[-1].start()
    tail = text[start:]
    cut_markers = ("───", "idle ·", "Dot · working", "› Ask Codex", "ctrl+/ to switch")
    out_lines: list[str] = []
    for ln in tail.splitlines():
        stripped = ln.strip()
        if any(stripped.startswith(cm) or cm in stripped for cm in cut_markers):
            break
        if out_lines and _USER_LINE_RE.match(ln):
            break
        out_lines.append(ln.rstrip())
    return redact("\n".join(out_lines).strip())


def run_tui_dot(
    *,
    prompt: str,
    cwd: str,
    proxy: str | None = None,
    no_daemon: bool = True,
    wait_seconds: int = 150,
    settle_seconds: int = 16,
    codex_exe: str | None = None,
) -> tuple[int, dict[str, object]]:
    """Launch `codex.exe --enable tui_dots`, open `/dot`, send prompt, capture reply."""
    if os.name != "nt":
        return 2, {"status": "ERROR", "error": "tui_dot ConPTY bridge is currently Windows-only"}

    import ctypes.wintypes as wt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    extended_si = 0x00080000
    attr_conpty = 0x00020016
    startf_std = 0x00000100
    create_unicode_env = 0x00000400

    class COORD(ctypes.Structure):
        _fields_ = [("X", wt.SHORT), ("Y", wt.SHORT)]

    class STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ("cb", wt.DWORD),
            ("lpReserved", wt.LPWSTR),
            ("lpDesktop", wt.LPWSTR),
            ("lpTitle", wt.LPWSTR),
            ("dwX", wt.DWORD),
            ("dwY", wt.DWORD),
            ("dwXSize", wt.DWORD),
            ("dwYSize", wt.DWORD),
            ("dwXCountChars", wt.DWORD),
            ("dwYCountChars", wt.DWORD),
            ("dwFillAttribute", wt.DWORD),
            ("dwFlags", wt.DWORD),
            ("wShowWindow", wt.WORD),
            ("cbReserved2", wt.WORD),
            ("lpReserved2", ctypes.POINTER(wt.BYTE)),
            ("hStdInput", wt.HANDLE),
            ("hStdOutput", wt.HANDLE),
            ("hStdError", wt.HANDLE),
            ("lpAttributeList", ctypes.c_void_p),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wt.HANDLE),
            ("hThread", wt.HANDLE),
            ("dwProcessId", wt.DWORD),
            ("dwThreadId", wt.DWORD),
        ]

    hpcon = ctypes.c_void_p
    kernel32.CreatePipe.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.POINTER(wt.HANDLE), ctypes.c_void_p, wt.DWORD]
    kernel32.CreatePipe.restype = wt.BOOL
    kernel32.CreatePseudoConsole.argtypes = [COORD, wt.HANDLE, wt.HANDLE, wt.DWORD, ctypes.POINTER(hpcon)]
    kernel32.CreatePseudoConsole.restype = ctypes.c_long
    kernel32.ClosePseudoConsole.argtypes = [hpcon]
    kernel32.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wt.DWORD, wt.DWORD, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.InitializeProcThreadAttributeList.restype = wt.BOOL
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p, wt.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p
    ]
    kernel32.UpdateProcThreadAttribute.restype = wt.BOOL
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.CreateProcessW.argtypes = [
        wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD,
        ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION)
    ]
    kernel32.CreateProcessW.restype = wt.BOOL
    kernel32.ReadFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
    kernel32.ReadFile.restype = wt.BOOL
    kernel32.WriteFile.argtypes = [wt.HANDLE, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
    kernel32.WriteFile.restype = wt.BOOL
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.TerminateProcess.argtypes = [wt.HANDLE, wt.UINT]
    kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]

    exe = codex_exe or discover_codex_exe()
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    effective_proxy = (proxy or "").strip() or detect_proxy()
    if effective_proxy:
        env["HTTP_PROXY"] = effective_proxy
        env["HTTPS_PROXY"] = effective_proxy
        env["ALL_PROXY"] = effective_proxy
    env_block = ctypes.create_unicode_buffer("\0".join(sorted(f"{k}={v}" for k, v in env.items())) + "\0\0")

    in_r, in_w = wt.HANDLE(), wt.HANDLE()
    out_r, out_w = wt.HANDLE(), wt.HANDLE()
    if not kernel32.CreatePipe(ctypes.byref(in_r), ctypes.byref(in_w), None, 0):
        raise OSError(ctypes.get_last_error(), "CreatePipe in")
    if not kernel32.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), None, 0):
        raise OSError(ctypes.get_last_error(), "CreatePipe out")

    hpc = hpcon()
    hr = kernel32.CreatePseudoConsole(COORD(120, 45), in_r, out_w, 0, ctypes.byref(hpc))
    if hr != 0:
        raise OSError(hr, f"CreatePseudoConsole HRESULT={hr:#x}")
    kernel32.CloseHandle(in_r)
    kernel32.CloseHandle(out_w)

    attr_size = ctypes.c_size_t(0)
    kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(attr_size))
    attr_buf = ctypes.create_string_buffer(attr_size.value)
    kernel32.InitializeProcThreadAttributeList(attr_buf, 1, 0, ctypes.byref(attr_size))
    kernel32.UpdateProcThreadAttribute(attr_buf, 0, attr_conpty, hpc, ctypes.sizeof(hpc), None, None)

    si = STARTUPINFOEXW()
    si.cb = ctypes.sizeof(si)
    si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)
    si.dwFlags = startf_std

    args_str = f'"{exe}" {"--no-daemon " if no_daemon else ""}--enable tui_dots'
    cmdline = ctypes.create_unicode_buffer(args_str)
    pi = PROCESS_INFORMATION()
    if not kernel32.CreateProcessW(
        None,
        cmdline,
        None,
        None,
        False,
        extended_si | create_unicode_env,
        env_block,
        str(Path(cwd).resolve()),
        ctypes.byref(si),
        ctypes.byref(pi),
    ):
        raise OSError(ctypes.get_last_error(), "CreateProcessW")

    chunks: list[bytes] = []
    lock = threading.Lock()
    stop_flag = threading.Event()

    def reader() -> None:
        buf = ctypes.create_string_buffer(8192)
        nread = wt.DWORD(0)
        while not stop_flag.is_set():
            ok = kernel32.ReadFile(out_r, buf, len(buf), ctypes.byref(nread), None)
            if not ok or nread.value == 0:
                break
            with lock:
                chunks.append(buf.raw[: nread.value])

    threading.Thread(target=reader, daemon=True).start()

    def send(data: bytes) -> None:
        nwritten = wt.DWORD(0)
        kernel32.WriteFile(in_w, data, len(data), ctypes.byref(nwritten), None)

    def get_clean(start_idx: int = 0) -> str:
        with lock:
            raw = b"".join(chunks[start_idx:]).decode("utf-8", errors="replace")
        return strip_tui_noise(raw)

    try:
        # Wait for TUI ready + coding thread startup
        t_boot = time.monotonic()
        while time.monotonic() - t_boot < 20.0:
            cur = get_clean(0)
            if "Ask Codex" in cur and ("warnings" in cur or "YOLO" in cur or "shortcuts" in cur):
                break
            time.sleep(1.0)
        time.sleep(8.0)

        opened = False
        for _ in range(3):
            with lock:
                mark = len(chunks)
            send(b"\x15/dot")
            time.sleep(1.5)
            send(b"\r")
            t_open = time.monotonic()
            while time.monotonic() - t_open < 15.0:
                time.sleep(1.5)
                seg = get_clean(mark)
                if re.search(r"Summoning|dot\s*│|you\s*│", seg):
                    opened = True
                    break
                if "Wait for the coding thread" in seg or "Waitforthecodingthread" in seg:
                    break
            if opened:
                break
            time.sleep(6.0)

        if not opened:
            return 2, {"status": "ERROR", "error": "failed to open /dot inside Codex TUI"}

        time.sleep(5.0)
        with lock:
            send_mark = len(chunks)

        # Unique per-call nonce marker guarantees we never return a stale/prior Dot message
        nonce = f"dot-req-{uuid.uuid4().hex[:8]}"
        body_text = prompt.replace("\r\n", " ").replace("\n", " ").strip()
        marker_text = f"[{nonce}] {body_text}"
        send(marker_text.encode("utf-8"))
        time.sleep(1.5)
        send(b"\r")

        t0 = time.monotonic()
        last_reply = ""
        stable_since: float | None = None
        saw_dot = False
        saw_idle = False
        settled = False
        while time.monotonic() - t0 < float(wait_seconds):
            time.sleep(3.0)
            with lock:
                cur_raw = b"".join(chunks[send_mark:]).decode("utf-8", errors="replace")
            cur_clean = strip_tui_noise(cur_raw)
            cur_reply = extract_latest_dot_reply(cur_clean, marker=nonce)
            if cur_reply:
                saw_dot = True
            saw_idle = is_completion_confirmed(cur_clean, nonce, cur_reply)
            if saw_dot and saw_idle and cur_reply == last_reply:
                if stable_since is None:
                    stable_since = time.monotonic()
                elif time.monotonic() - stable_since >= float(settle_seconds):
                    settled = True
                    break
            else:
                last_reply = cur_reply
                stable_since = None

        final_clean = get_clean(send_mark)
        reply = extract_latest_dot_reply(final_clean, marker=nonce)
        elapsed = round(time.monotonic() - t0, 1)
        if not saw_dot or not reply:
            return 124, {
                "status": "TIMEOUT",
                "completion_confirmed": False,
                "elapsed_s": elapsed,
                "error": "timed out waiting for a Dot reply matching this request nonce",
            }
        if not settled or not saw_idle:
            return 3, {
                "status": "UNCONFIRMED",
                "completion_confirmed": False,
                "elapsed_s": elapsed,
                "nonce": nonce,
                "reply": reply,
                "error": "Dot reply seen but explicit idle completion state was not confirmed before deadline",
            }
        return 0, {
            "status": "OK",
            "completion_confirmed": True,
            "elapsed_s": elapsed,
            "nonce": nonce,
            "reply": reply,
        }
    finally:
        stop_flag.set()
        try:
            send(b"\x03\x03")
        except Exception:
            pass
        time.sleep(0.2)
        kernel32.TerminateProcess(pi.hProcess, 0)
        kernel32.WaitForSingleObject(pi.hProcess, 2000)
        kernel32.ClosePseudoConsole(hpc)
        kernel32.DeleteProcThreadAttributeList(attr_buf)
        kernel32.CloseHandle(pi.hProcess)
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(in_w)
        kernel32.CloseHandle(out_r)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="tui-dot: Experimental Windows ConPTY helper to message OpenAI Dot via Codex TUI /dot"
    )
    ap.add_argument("--prompt", default="", help="Inline prompt text")
    ap.add_argument("--prompt-file", default="", help="Path to UTF-8 prompt file")
    ap.add_argument("--workdir", default=".", help="Working directory for Codex TUI (default: .)")
    ap.add_argument("--output", default="", help="Optional output file path for the redacted Dot reply")
    ap.add_argument("--wait-seconds", type=int, default=150, help="Max wait seconds for Dot reply (default: 150)")
    ap.add_argument("--settle-seconds", type=int, default=16, help="Output stability window before returning (default: 16)")
    ap.add_argument("--proxy", default="", help="Optional explicit HTTP/HTTPS proxy URL")
    ap.add_argument("--use-daemon", action="store_true", help="Omit --no-daemon when launching Codex CLI")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if bool(args.prompt) == bool(args.prompt_file):
        ap.error("Specify exactly one of --prompt or --prompt-file")
    prompt_text = args.prompt if args.prompt else Path(args.prompt_file).read_text(encoding="utf-8")
    rc, payload = run_tui_dot(
        prompt=prompt_text,
        cwd=args.workdir,
        proxy=args.proxy.strip() or None,
        no_daemon=not args.use_daemon,
        wait_seconds=args.wait_seconds,
        settle_seconds=args.settle_seconds,
    )
    if args.output and payload.get("reply"):
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out_path, str(payload["reply"]) + "\n")
        payload = {k: v for k, v in payload.items() if k != "reply"}
        payload["output"] = str(out_path)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
