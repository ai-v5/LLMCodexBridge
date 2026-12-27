"""Fast, resumable, long-timeout local wrapper for OpenAI Codex CLI.

Defaults:
- Model: `gpt-6.3-astra`
- Service tier: `fast` on BOTH initial `codex exec` (`--service-tier fast`)
  AND `codex exec resume` (`-c service_tier="fast"`).
- Timeouts: 1200s per leg, 3600s total, auto-resume up to 2 legs by exact `thread_id`
  (never uses race-prone `--last`).
- Transient network/proxy resilience: bounded retries (`--net-retries 2`) with backoff
  for proxy/TLS/5xx/EOF blips, resuming exact `thread_id` if already created.
- Isolation & startup speed: `--ignore-user-config`, `--no-read-memories`, and
  `--no-subagents` enabled by default on initial `exec` (override via flags).
- Structured outputs: `--output-schema <file>` enforced on BOTH initial `exec` and `exec resume`.
- Hygiene & safety: always pipes prompt via stdin (`-`), credential/JWT redaction,
  atomic `.tmp` -> final replace for both output and `.meta.json`, cleans up `.attempt*.raw`
  on success (unless `--keep-raw`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from .proxy import detect_proxy
from .sanitize import redact, redact_obj, sanitize_proxy_url

ROLE_PROMPTS: dict[str, str] = {
    "general": (
        "You are a rigorous senior staff software and systems engineer. "
        "Provide concrete, verifiable, technically precise outputs with zero fluff."
    ),
    "architect": (
        "You are a principal distributed-systems and software architect. "
        "Produce unambiguous, self-consistent engineering specifications with explicit "
        "state machines, invariants, failure modes, and testable acceptance criteria."
    ),
    "reviewer": (
        "You are an independent senior code and design reviewer. "
        "Focus on correctness bugs, edge cases, contract mismatches, maintainability risks, "
        "and provide minimal, concrete fixes with file:line citations where available."
    ),
    "auditor": (
        "You are a disciplined systems reliability and bottleneck auditor. "
        "Prioritize findings strictly by verified evidence and concrete failure paths."
    ),
    "red_team": (
        "You are an adversarial red-team systems and security reviewer. Actively hunt for "
        "concurrency races, deadlocks, crash-recovery gaps, sandbox bypasses, false-green "
        "monitoring, and operational mismatches. Be blunt, concise, and evidence-driven."
    ),
    "security": (
        "You are an application and infrastructure security auditor. Identify concrete "
        "credential exposure, injection, authz/authn, supply-chain, and trust-boundary "
        "issues with severity (P0/P1/P2) and minimal deterministic remediations."
    ),
    "spec_writer": (
        "You are a technical specification writer. Convert rough requirements into clear, "
        "minimal, testable contracts, schemas, and rollout checklists with explicit non-goals."
    ),
}

TRANSIENT_ERROR_PATTERNS = (
    re.compile(r"(?i)connection reset|broken pipe|unexpected eof|eof occurred|tls handshake (?:failed|error|timeout)|ssl (?:error|handshake failed)"),
    re.compile(r"(?i)proxy error|tunnel connection failed|failed to connect|timed out|etimedout"),
    re.compile(
        r"(?i)\b(?:http(?:/\d(?:\.\d)?)?\s+|status(?:\s+code)?[\s:=]+)(?:429|500|502|503|504)\b"
        r"|bad gateway|service unavailable|gateway timeout|internal server error|\brate limit(?:ed| exceeded)\b"
    ),
    re.compile(r"(?i)stream disconnected|stream closed|reconnecting\.\.\.|network error|network is unreachable|temporarily unavailable"),
    re.compile(
        r"(?i)\b(?:enotfound|econnrefused|econnreset|ehostunreach)\b"
        r"|dns\s+(?:lookup\s+failed|error|resolution\s+failed|failure)|failed to resolve"
        r"|websocket\s+(?:error|closed|disconnected|handshake\s+failed|timeout)"
        r"|http/?2\s+(?:error|stream\s+(?:error|reset|closed)|goaway|rst_stream)|empty reply|connection aborted"
    ),
)


def compute_backoff_s(attempt: int, *, base_s: float = 5.0, max_s: float = 30.0, jitter: bool = True) -> float:
    """Bounded exponential backoff with optional small positive jitter."""
    exp = max(0, attempt - 1)
    delay = min(max_s, base_s * (2 ** exp))
    if jitter:
        delay = min(max_s, delay + random.uniform(0.0, min(2.0, delay * 0.25)))
    return round(delay, 2)


def is_transient_error(stderr_text: str, stdout_text: str = "") -> bool:
    blob = f"{stderr_text or ''}\n{stdout_text or ''}"[-4000:]
    if not blob.strip():
        return False
    return any(p.search(blob) for p in TRANSIENT_ERROR_PATTERNS)


def is_definitive_pre_send_error(stderr_text: str, stdout_text: str = "") -> bool:
    """Return True only for transport errors occurring strictly before TCP connect/HTTP send."""
    blob = f"{stderr_text or ''}\n{stdout_text or ''}"[-4000:]
    if not blob.strip():
        return False
    pre_send_patterns = (
        re.compile(r"(?i)\b(?:enotfound|econnrefused|ehostunreach)\b|dns\s+(?:lookup\s+failed|error|resolution\s+failed|failure)|failed to resolve"),
    )
    return any(p.search(blob) for p in pre_send_patterns)


def parse_retry_after_s(text: str, *, max_s: float = 30.0) -> float | None:
    """Extract numeric Retry-After delay in seconds if present in error output."""
    m = re.search(r"(?i)\bretry[- ]after\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", text or "")
    if not m:
        return None
    try:
        return min(max_s, max(0.5, float(m.group(1))))
    except ValueError:
        return None


def _kill_process_tree(pid: int) -> None:
    """Best-effort cleanup of child process tree after timeout."""
    if pid <= 0:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=5,
            )
        else:
            os.kill(pid, 9)
    except Exception:
        pass


def _run_subprocess_with_cleanup(
    cmd: list[str],
    *,
    env: dict[str, str],
    input_text: str,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    """Run subprocess with explicit process-tree termination on TimeoutExpired."""
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        out, err = proc.communicate(input=input_text, timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except subprocess.TimeoutExpired as exc:
        _kill_process_tree(proc.pid)
        try:
            proc.kill()
        except Exception:
            pass
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:
            out, err = "", ""
        exc.stdout = out
        exc.stderr = err
        raise


def discover_codex_exe() -> str:
    env_p = os.environ.get("CODEX_EXE", "").strip()
    if env_p and Path(env_p).is_file():
        return env_p
    found = shutil.which("codex")
    if found:
        return found
    if os.name == "nt":
        r = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-AppxPackage -Name 'OpenAI.Codex' | Sort-Object Version -Descending | Select-Object -First 1).InstallLocation",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        loc = r.stdout.strip()
        if loc:
            cand = Path(loc) / "app" / "resources" / "codex.exe"
            if cand.is_file():
                return str(cand)
    raise FileNotFoundError(
        "Could not locate local codex binary (set CODEX_EXE env var if installed elsewhere)."
    )


def parse_leg_tokens(stderr_text: str, stdout_text: str = "") -> tuple[int, int, str | None]:
    """Return (input_tokens, output_tokens, fallback_str)."""
    total_in = 0
    total_out = 0
    found = False
    for line in (stdout_text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("type") == "turn.completed" and isinstance(obj.get("usage"), dict):
            u = obj["usage"]
            total_in += int(u.get("input_tokens") or 0)
            total_out += int(u.get("output_tokens") or 0)
            found = True
    if found:
        return total_in, total_out, None
    m = re.search(r"tokens used\s*\n\s*([0-9,]+)", stderr_text or "", re.I)
    if m:
        return 0, 0, m.group(1)
    return 0, 0, None


def extract_thread_id(jsonl_text: str) -> str:
    for line in (jsonl_text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("type") == "thread.started" and obj.get("thread_id"):
            return str(obj["thread_id"])
        if obj.get("thread_id"):
            return str(obj["thread_id"])
    return ""


def count_tool_calls(jsonl_text: str) -> int:
    count = 0
    for line in (jsonl_text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        item = obj.get("item") if isinstance(obj.get("item"), dict) else {}
        itype = str(item.get("type") or obj.get("type") or "").lower()
        if obj.get("type") == "item.started" and any(
            k in itype for k in ("command_execution", "tool_call", "mcp_tool", "file_change", "web_search")
        ):
            count += 1
        elif itype in ("function_call", "tool_use", "command_execution"):
            count += 1
    return count


def _validate_node(value: object, schema: dict[str, object], path: str = "$") -> tuple[bool, str]:
    stype = schema.get("type")
    if isinstance(stype, str):
        ok_type = (
            (stype == "object" and isinstance(value, dict))
            or (stype == "array" and isinstance(value, list))
            or (stype == "string" and isinstance(value, str))
            or (stype == "boolean" and isinstance(value, bool))
            or (stype == "integer" and isinstance(value, int) and not isinstance(value, bool))
            or (stype == "number" and isinstance(value, (int, float)) and not isinstance(value, bool))
            or (stype == "null" and value is None)
        )
        if not ok_type:
            return False, f"{path}: expected type {stype}"
    if "enum" in schema and isinstance(schema["enum"], list):
        if value not in schema["enum"]:
            return False, f"{path}: value not in enum {schema['enum']}"
    if isinstance(value, dict):
        req = schema.get("required")
        if isinstance(req, list):
            missing = [k for k in req if k not in value]
            if missing:
                return False, f"{path}: missing required keys: {missing}"
        props = schema.get("properties")
        if schema.get("additionalProperties") is False and isinstance(props, dict):
            extra = [k for k in value.keys() if k not in props]
            if extra:
                return False, f"{path}: unexpected keys: {extra}"
        if isinstance(props, dict):
            for k, sub in props.items():
                if k in value and isinstance(sub, dict):
                    ok, err = _validate_node(value[k], sub, f"{path}.{k}")
                    if not ok:
                        return False, err
    if isinstance(value, list) and isinstance(schema.get("items"), dict):
        item_schema = schema["items"]
        assert isinstance(item_schema, dict)
        for idx, elem in enumerate(value):
            ok, err = _validate_node(elem, item_schema, f"{path}[{idx}]")
            if not ok:
                return False, err
    return True, ""


def validate_json_output_if_schema(content: str, schema_path: str) -> tuple[bool, str]:
    """Fail-closed zero-dependency JSON Schema subset validator."""
    if not schema_path:
        return True, ""
    try:
        parsed = json.loads(content)
    except Exception as exc:
        return False, f"output is not valid JSON for --output-schema: {exc}"
    try:
        schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"failed to load --output-schema file: {exc}"
    if not isinstance(schema, dict):
        return False, "--output-schema root must be a JSON object"
    return _validate_node(parsed, schema, "$")


def _redact_output_text(text: str) -> str:
    """Redact credentials recursively when output is valid JSON, otherwise via regex."""
    normalized = (text or "").replace("\r\n", "\n")
    stripped = normalized.strip()
    if stripped and stripped[0] in "{[":
        try:
            parsed = json.loads(stripped)
            return json.dumps(redact_obj(parsed), ensure_ascii=False)
        except Exception:
            pass
    return redact(normalized)
def atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    tmp.write_bytes(data)
    tmp.replace(path)


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.replace("\r\n", "\n").encode("utf-8"))


def build_exec_cmd(
    codex: str,
    *,
    model: str,
    effort: str,
    output_raw_path: Path,
    service_tier: str,
    ignore_user_config: bool,
    no_read_memories: bool,
    no_subagents: bool,
    ephemeral: bool,
    allow_read_tools: bool,
    unsafe_bypass_sandbox: bool = False,
    schema_abs: str,
    workdir: str | None,
) -> list[str]:
    """Build command list for initial `codex exec`.

    Keeps `--sandbox read-only` even when `--allow-read-tools` is enabled;
    bypassing the sandbox requires explicit `unsafe_bypass_sandbox=True`.
    """
    cmd = [codex, "exec"]
    if ignore_user_config:
        cmd.append("--ignore-user-config")
    if no_read_memories:
        cmd.append("--no-read-memories")
    if no_subagents:
        cmd.append("--no-subagents")
    if ephemeral:
        cmd.append("--ephemeral")
    cmd.append("--skip-git-repo-check")
    if unsafe_bypass_sandbox:
        cmd.append("--dangerously-bypass-approvals-and-sandbox")
    else:
        cmd.extend(["--sandbox", "read-only"])
    cmd.extend([
        "--json",
        "-m",
        model,
        "--effort",
        effort,
        "-o",
        str(output_raw_path),
    ])
    if service_tier:
        cmd.extend(["--service-tier", service_tier])
    if schema_abs:
        cmd.extend(["--output-schema", schema_abs])
    if workdir:
        cmd.extend(["-C", str(Path(workdir).resolve())])
    cmd.append("-")
    return cmd


def build_resume_cmd(
    codex: str,
    *,
    thread_id: str,
    model: str,
    effort: str,
    output_raw_path: Path,
    service_tier: str,
    ignore_user_config: bool,
    allow_read_tools: bool,
    unsafe_bypass_sandbox: bool = False,
    schema_abs: str,
) -> list[str]:
    """Build command list for `codex exec resume <thread_id>`.

    `codex exec resume` omits `--sandbox`, `-C`, and `--service-tier`;
    use `-c service_tier="<tier>"` so resumed legs stay on the same tier.
    """
    cmd = [codex, "exec", "resume"]
    if ignore_user_config:
        cmd.append("--ignore-user-config")
    if service_tier:
        cmd.extend(["-c", f'service_tier="{service_tier}"'])
    if unsafe_bypass_sandbox:
        cmd.append("--dangerously-bypass-approvals-and-sandbox")
    if schema_abs:
        cmd.extend(["--output-schema", schema_abs])
    cmd.extend([
        "--skip-git-repo-check",
        "--json",
        "-m",
        model,
        "--effort",
        effort,
        "-o",
        str(output_raw_path),
        thread_id,
        "-",
    ])
    return cmd


def run_doctor(explicit_proxy: str | None) -> int:
    info: dict[str, object] = {"status": "OK"}
    try:
        codex = discover_codex_exe()
        info["codex_exe"] = codex
        ver = subprocess.run([codex, "--version"], capture_output=True, text=True, timeout=10)
        info["codex_version"] = (ver.stdout or ver.stderr).strip()
        exec_h = subprocess.run([codex, "exec", "--help"], capture_output=True, text=True, timeout=10)
        res_h = subprocess.run([codex, "exec", "resume", "--help"], capture_output=True, text=True, timeout=10)
        eh = exec_h.stdout or ""
        rh = res_h.stdout or ""
        info["supports_exec_service_tier"] = "--service-tier" in eh
        info["supports_resume_config_override"] = "--config" in rh
        info["supports_output_schema"] = "--output-schema" in eh
        info["supports_resume_output_schema"] = "--output-schema" in rh
        info["supports_no_read_memories"] = "--no-read-memories" in eh
        info["supports_no_subagents"] = "--no-subagents" in eh
    except Exception as exc:
        info["status"] = "ERROR"
        info["error"] = str(exc)
    info["proxy"] = sanitize_proxy_url(explicit_proxy or detect_proxy())
    info["defaults"] = {
        "model": "gpt-6.3-astra",
        "effort": "high",
        "service_tier": "fast",
        "timeout_s": 1200,
        "total_timeout_s": 3600,
        "auto_resume": 2,
        "net_retries": 2,
        "ignore_user_config": True,
        "no_read_memories": True,
        "no_subagents": True,
        "always_stdin": True,
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0 if info["status"] == "OK" else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="codex-bridge: Fast, resumable, long-timeout local Codex CLI wrapper"
    )
    ap.add_argument("--doctor", action="store_true", help="Verify local codex binary, flags, and proxy without invoking LLM")
    ap.add_argument("--role", choices=sorted(ROLE_PROMPTS.keys()), default="general")
    ap.add_argument("--system-prompt", default="", help="Optional explicit system prompt overriding --role")
    ap.add_argument("--model", default="gpt-6.3-astra")
    ap.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max", "ultra", "persistent"], default="high")
    ap.add_argument("--prompt", help="Inline prompt text (use --prompt-file for large inputs)")
    ap.add_argument("--prompt-file", help="Path to UTF-8 prompt file")
    ap.add_argument("--workdir", help="Optional working directory for initial Codex exec (-C)")
    ap.add_argument("--output", help="Output file path for assistant final message")
    ap.add_argument("--output-schema", default="", help="Optional JSON Schema file passed via --output-schema on exec AND resume")
    ap.add_argument("--timeout", type=int, default=1200, help="Soft timeout per leg in seconds (default 1200 = 20m)")
    ap.add_argument("--total-timeout", type=int, default=3600, help="Total wall-clock budget across resumes (default 3600 = 60m)")
    ap.add_argument("--auto-resume", type=int, default=2, help="Max automatic `codex exec resume <thread_id>` legs on timeout/empty output (default 2)")
    ap.add_argument("--net-retries", type=int, default=2, help="Max transient proxy/TLS/5xx retries with backoff (default 2)")
    ap.add_argument("--resume-thread", default="", help="Optional explicit thread_id to resume directly (never uses --last)")
    ap.add_argument("--service-tier", default="fast", help="Service tier on BOTH exec and resume (default: fast; pass '' to omit)")
    ap.add_argument("--use-user-config", action="store_true", help="Load $CODEX_HOME/config.toml instead of passing --ignore-user-config")
    ap.add_argument("--allow-read-tools", action="store_true", help="Allow Codex to read local files inside --sandbox read-only")
    ap.add_argument("--unsafe-bypass-sandbox", action="store_true", help="Explicitly pass --dangerously-bypass-approvals-and-sandbox (NOT enabled by --allow-read-tools)")
    ap.add_argument("--retry-ambiguous-timeout", action="store_true", help="Allow re-running fresh exec on pre-thread_id timeout (may duplicate accepted work)")
    ap.add_argument("--allow-unsafe-reexec", action="store_true", help="Allow re-running fresh exec on pre-thread_id errors even without a confirmed thread_id")
    ap.add_argument("--allow-codex-memories", action="store_true", help="Allow Codex to read saved memories (default passes --no-read-memories)")
    ap.add_argument("--allow-codex-subagents", action="store_true", help="Allow Codex to spawn subagents (default passes --no-subagents)")
    ap.add_argument("--ephemeral", action="store_true", help="Disable session persistence (disables resume)")
    ap.add_argument("--keep-raw", action="store_true", help="Keep intermediate .attempt*.raw files after successful publish")
    ap.add_argument("--call-id", default="", help="Optional caller-supplied unique call_id echoed into .meta.json (default random uuid4)")
    ap.add_argument("--proxy", default="", help="Explicit HTTP/HTTPS proxy URL (overrides auto-detection)")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.doctor:
        return run_doctor(args.proxy.strip() or None)

    if not args.output:
        ap.error("--output is required unless --doctor is set")
    if bool(args.prompt) == bool(args.prompt_file):
        ap.error("Specify exactly one of --prompt or --prompt-file")
    if args.ephemeral and args.auto_resume > 0:
        ap.error("--ephemeral cannot be combined with --auto-resume > 0")
    if args.output_schema and not Path(args.output_schema).is_file():
        ap.error(f"--output-schema file not found: {args.output_schema}")

    if args.prompt:
        raw_prompt_bytes = args.prompt.replace("\r\n", "\n").encode("utf-8")
        user_prompt = args.prompt.replace("\r\n", "\n")
    else:
        raw_prompt_bytes = Path(args.prompt_file).read_bytes()
        user_prompt = raw_prompt_bytes.decode("utf-8").replace("\r\n", "\n")

    sys_role = args.system_prompt.strip() or ROLE_PROMPTS[args.role]
    if args.allow_read_tools:
        constraint = (
            "Read ONLY the local files referenced in the task. Do NOT modify any files, "
            "run remote SSH, or execute destructive commands. Output your complete final deliverable directly."
        )
    else:
        constraint = (
            "Do NOT call any shell, PowerShell, search, or file-read tools. "
            "All required source/data is already provided below; analyze it directly in one pass "
            "and output your complete final deliverable immediately."
        )

    prompt_sha256 = hashlib.sha256(raw_prompt_bytes).hexdigest()
    full_prompt = f"[SYSTEM ROLE]\n{sys_role}\n\n[EXECUTION CONSTRAINT]\n{constraint}\n\n[TASK]\n{user_prompt}"
    manual_resume = bool(args.resume_thread.strip())
    effective_initial_prompt = user_prompt if manual_resume else full_prompt
    input_sha256 = hashlib.sha256(effective_initial_prompt.encode("utf-8")).hexdigest()

    codex = discover_codex_exe()
    proxy = args.proxy.strip() or detect_proxy()
    env = os.environ.copy()
    if proxy:
        env["HTTP_PROXY"] = proxy
        env["HTTPS_PROXY"] = proxy
        env["ALL_PROXY"] = proxy

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path = out_path.with_suffix(out_path.suffix + ".meta.json")
    schema_abs = str(Path(args.output_schema).resolve()) if args.output_schema else ""

    call_id = args.call_id.strip() or uuid.uuid4().hex
    t0_all = time.monotonic()
    thread_id = args.resume_thread.strip()
    resumes_used = 0
    net_retries_used = 0
    leg_idx = 0
    proc_rc = -1
    last_stderr = ""
    last_stdout = ""
    timed_out = False
    retry_reason = "initial"
    raw_files: list[Path] = []
    raw_dir_obj: tempfile.TemporaryDirectory[str] | None = None
    if args.keep_raw:
        raw_dir = out_path.parent / f".codex-raw-{call_id[:12]}"
        raw_dir.mkdir(parents=True, exist_ok=True)
    else:
        raw_dir_obj = tempfile.TemporaryDirectory(prefix=f"codex-{call_id[:12]}-")
        raw_dir = Path(raw_dir_obj.name)

    last_msg_path = raw_dir / "attempt0.raw"
    tier = (args.service_tier or "").strip()

    cum_in_tokens = 0
    cum_out_tokens = 0
    total_tool_calls = 0
    fallback_token_str: str | None = None

    try:
      while True:
        rem_total = args.total_timeout - (time.monotonic() - t0_all)
        if rem_total <= 5:
            timed_out = True
            break
        leg_timeout = min(args.timeout, int(rem_total))
        last_msg_path = raw_dir / f"attempt{leg_idx}.raw"
        raw_files.append(last_msg_path)

        use_resume = manual_resume or (leg_idx > 0 and bool(thread_id))
        if not use_resume:
            cmd = build_exec_cmd(
                codex,
                model=args.model,
                effort=args.effort,
                output_raw_path=last_msg_path,
                service_tier=tier,
                ignore_user_config=not args.use_user_config,
                no_read_memories=not args.allow_codex_memories,
                no_subagents=not args.allow_codex_subagents,
                ephemeral=bool(args.ephemeral),
                allow_read_tools=bool(args.allow_read_tools),
                unsafe_bypass_sandbox=bool(args.unsafe_bypass_sandbox),
                schema_abs=schema_abs,
                workdir=args.workdir,
            )
            leg_prompt = full_prompt
        else:
            if not thread_id:
                timed_out = retry_reason == "timeout"
                break
            cmd = build_resume_cmd(
                codex,
                thread_id=thread_id,
                model=args.model,
                effort=args.effort,
                output_raw_path=last_msg_path,
                service_tier=tier,
                ignore_user_config=not args.use_user_config,
                allow_read_tools=bool(args.allow_read_tools),
                unsafe_bypass_sandbox=bool(args.unsafe_bypass_sandbox),
                schema_abs=schema_abs,
            )
            if leg_idx == 0 and manual_resume:
                leg_prompt = user_prompt
            elif retry_reason == "empty_output":
                leg_prompt = (
                    "Your previous turn exited cleanly without writing a final response. "
                    "Preserve all read-only constraints and output the complete final deliverable now."
                )
            elif retry_reason == "invalid_schema":
                leg_prompt = (
                    "Your previous turn output was truncated or did not satisfy the required JSON schema. "
                    "Preserve all read-only constraints and output ONLY the complete, valid JSON matching the schema."
                )
            elif retry_reason == "transient_net":
                leg_prompt = (
                    "Your previous turn was interrupted by a transient network/proxy disconnect. "
                    "Continue seamlessly from where you stopped, preserve all read-only constraints, "
                    "and output the complete final deliverable."
                )
            else:
                leg_prompt = (
                    "Your previous run hit the local wall-clock soft timeout. "
                    "Continue seamlessly from where you stopped, preserve all read-only constraints, "
                    "and output the complete final deliverable."
                )

        try:
            proc = _run_subprocess_with_cleanup(
                cmd,
                env=env,
                input_text=leg_prompt,
                timeout=leg_timeout,
            )
            last_stdout = proc.stdout or ""
            last_stderr = proc.stderr or ""
            total_tool_calls += count_tool_calls(last_stdout)
            if not thread_id:
                thread_id = extract_thread_id(last_stdout)
            leg_in, leg_out, fb = parse_leg_tokens(last_stderr, last_stdout)
            cum_in_tokens += leg_in
            cum_out_tokens += leg_out
            if fb:
                fallback_token_str = fb
            proc_rc = proc.returncode
            timed_out = False

            if proc_rc == 0 and last_msg_path.is_file() and last_msg_path.stat().st_size > 0:
                if args.output_schema:
                    raw_text = _redact_output_text(last_msg_path.read_text(encoding="utf-8", errors="replace"))
                    ok_s, _ = validate_json_output_if_schema(raw_text, args.output_schema)
                    if not ok_s and thread_id and resumes_used < args.auto_resume:
                        resumes_used += 1
                        retry_reason = "invalid_schema"
                        leg_idx += 1
                        continue
                break

            if proc_rc == 0:
                if thread_id and resumes_used < args.auto_resume:
                    resumes_used += 1
                    retry_reason = "empty_output"
                    leg_idx += 1
                    continue
                break

            # Known thread_id can safely resume on transient errors.
            # Without thread_id, never re-exec unless explicitly opted in via --allow-unsafe-reexec.
            eligible_retry = (
                is_transient_error(last_stderr, last_stdout)
                if thread_id
                else (args.allow_unsafe_reexec and is_definitive_pre_send_error(last_stderr, last_stdout))
            )
            if net_retries_used < args.net_retries and eligible_retry:
                retry_after = parse_retry_after_s(last_stderr + "\n" + last_stdout)
                delay = retry_after if retry_after is not None else compute_backoff_s(net_retries_used + 1)
                rem_after = args.total_timeout - (time.monotonic() - t0_all)
                if rem_after > delay + 5:
                    net_retries_used += 1
                    retry_reason = "transient_net"
                    leg_idx += 1
                    time.sleep(delay)
                    continue
            break

        except subprocess.TimeoutExpired as exc:
            out_chunk = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode("utf-8", errors="replace")
            err_chunk = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", errors="replace")
            if not thread_id:
                thread_id = extract_thread_id(out_chunk)
            leg_in, leg_out, fb = parse_leg_tokens(err_chunk, out_chunk)
            cum_in_tokens += leg_in
            cum_out_tokens += leg_out
            if fb:
                fallback_token_str = fb
            last_stdout = out_chunk
            last_stderr = err_chunk
            total_tool_calls += count_tool_calls(out_chunk)
            timed_out = True
            if thread_id:
                if resumes_used >= args.auto_resume:
                    break
                resumes_used += 1
                retry_reason = "timeout"
                leg_idx += 1
            elif args.retry_ambiguous_timeout and net_retries_used < args.net_retries:
                delay = compute_backoff_s(net_retries_used + 1)
                rem_after = args.total_timeout - (time.monotonic() - t0_all)
                if rem_after <= delay + 5:
                    break
                net_retries_used += 1
                retry_reason = "transient_net"
                leg_idx += 1
                time.sleep(delay)
            else:
                break

      elapsed = time.monotonic() - t0_all
      if cum_in_tokens > 0 or cum_out_tokens > 0:
          tokens = f"in={cum_in_tokens},out={cum_out_tokens}"
      elif fallback_token_str:
          tokens = fallback_token_str
      else:
          tokens = "?"

      content = ""
      if not timed_out and last_msg_path.is_file():
          content = _redact_output_text(last_msg_path.read_text(encoding="utf-8", errors="replace"))
      content_bytes = content.encode("utf-8") if content else b""

      schema_ok, schema_err = (True, "")
      if content.strip() and args.output_schema:
          schema_ok, schema_err = validate_json_output_if_schema(content, args.output_schema)
          if not schema_ok and proc_rc == 0:
              proc_rc = 2

      output_sha256 = hashlib.sha256(content_bytes).hexdigest() if content_bytes else None
      meta = {
          "call_id": call_id,
          "role": args.role,
          "model": args.model,
          "effort": args.effort,
          "service_tier": tier or "default",
          "ignore_user_config": not args.use_user_config,
          "no_read_memories": not args.allow_codex_memories,
          "no_subagents": not args.allow_codex_subagents,
          "allow_read_tools": bool(args.allow_read_tools),
          "unsafe_bypass_sandbox": bool(args.unsafe_bypass_sandbox),
          "output_schema": args.output_schema or None,
          "schema_valid": schema_ok,
          "schema_error": schema_err or None,
          "tool_calls_count": total_tool_calls,
          "thread_id": thread_id or None,
          "resumes_used": resumes_used,
          "net_retries_used": net_retries_used,
          "elapsed_s": round(elapsed, 1),
          "tokens": tokens,
          "prompt_sha256": prompt_sha256,
          "input_sha256": input_sha256,
          "output_sha256": output_sha256,
          "output_bytes": len(content_bytes),
          "timed_out": timed_out,
          "rc": 124 if timed_out else proc_rc,
      }

      if timed_out:
          atomic_write_text(meta_path, json.dumps(meta, indent=2))
          print(
              f"STATUS=TIMEOUT role={args.role} model={args.model} effort={args.effort} tier={tier or 'default'} "
              f"elapsed={elapsed:.1f}s resumes={resumes_used} net_retries={net_retries_used} "
              f"thread_id={thread_id or 'none'}"
          )
          return 124

      if proc_rc != 0 or not content.strip():
          atomic_write_text(meta_path, json.dumps(meta, indent=2))
          err_tail = redact(last_stderr or last_stdout)[-400:].replace("\n", " | ")
          print(
              f"STATUS=ERROR rc={proc_rc} role={args.role} model={args.model} effort={args.effort} "
              f"tier={tier or 'default'} elapsed={elapsed:.1f}s resumes={resumes_used} "
              f"net_retries={net_retries_used} thread_id={thread_id or 'none'} tokens={tokens} err={err_tail}"
          )
          return proc_rc if proc_rc != 0 else 1

      atomic_write_bytes(out_path, content_bytes)
      atomic_write_text(meta_path, json.dumps(meta, indent=2))
      print(
          f"STATUS=OK role={args.role} model={args.model} effort={args.effort} tier={tier or 'default'} "
          f"elapsed={elapsed:.1f}s resumes={resumes_used} net_retries={net_retries_used} "
          f"thread_id={thread_id or 'none'} tokens={tokens} bytes={len(content_bytes)} output={out_path}"
      )
      return 0
    finally:
        if raw_dir_obj is not None:
            raw_dir_obj.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
