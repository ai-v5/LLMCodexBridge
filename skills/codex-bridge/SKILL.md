---
name: codex-bridge
description: >-
  Invoke local OpenAI Codex CLI (`codex` / `codex.exe`) cleanly and reliably
  from Antigravity or other agent sessions as a fast, resumable, long-timeout
  sidecar bridge. Defaults to `gpt-6.3-astra`, `--service-tier fast` on both
  initial `exec` and `exec resume` (`-c service_tier="fast"`), long timeouts
  (`1200s` per leg / `3600s` total with explicit `thread_id` auto-resume),
  dynamic proxy auto-detection, optional `--output-schema` JSON enforcement,
  credential redaction, and atomic output publishing.
---

# Codex Bridge Skill (`codex-bridge`)

Zero-dependency Python wrapper around local OpenAI Codex CLI tuned for **fast-tier `gpt-6.3-astra`**, **long wall-clock timeouts**, and **race-safe `thread_id` auto-resume**.

## Script Entry Point

Use [codex_bridge.py](./scripts/codex_bridge.py) (or `llm-codex-bridge` if installed via `pip install -e .`). If the skill folder is copied outside the repository, either install the package with `pip install -e .` or set `LLM_CODEX_BRIDGE_HOME` to the repository root.

### 1. Environment Self-Check (`--doctor`)

```bash
python skills/codex-bridge/scripts/codex_bridge.py --doctor
```

Verifies `codex` binary discovery, CLI flag support, and detected proxy without consuming any tokens.

### 2. Pure-Reasoning Single-Pass / Blind Review (Default)

Embed all required context into `--prompt-file` so Codex runs with `--sandbox read-only` and zero tool overhead:

```bash
python skills/codex-bridge/scripts/codex_bridge.py \
  --role reviewer \
  --effort high \
  --prompt-file ./prompt.txt \
  --output ./review.md
```

Defaults applied automatically:
- `--model gpt-6.3-astra`
- `--service-tier fast` on initial `codex exec`, and `-c service_tier="fast"` on `codex exec resume`
- `--ignore-user-config`, `--no-read-memories`, and `--no-subagents` enabled on initial `exec` (override via `--use-user-config`, `--allow-codex-memories`, `--allow-codex-subagents`)
- `--timeout 1200` (20m per leg), `--total-timeout 3600` (60m total), `--auto-resume 2` (exact `thread_id`, never `--last`), plus `--net-retries 2` for transient proxy/TLS/5xx disconnects
- `--output-schema` preserved across both `exec` and `exec resume`
- Prompts always piped via `stdin` (`-`) to avoid command-line length/escaping issues and process-list prompt leakage
- Automatic HTTP/HTTPS/SOCKS proxy detection from environment variables or Windows WinINet
- Credential/token/JWT redaction + atomic `.tmp` replace for both `--output` and `<output>.meta.json` + automatic cleanup of `.attempt*.raw` on success (pass `--keep-raw` to retain)

### 3. Strict JSON Output (`--output-schema`)

```bash
python skills/codex-bridge/scripts/codex_bridge.py \
  --role security \
  --effort high \
  --output-schema ./examples/verdict.schema.example.json \
  --prompt-file ./prompt.txt \
  --output ./verdict.json
```

### 4. Read-Only File Inspection Mode (`--allow-read-tools`)

Only pass `--allow-read-tools` (optionally with `--workdir <dir>`) when the prompt references local file paths that Codex must read directly.

### 5. Manual Resume by Explicit `thread_id`

```bash
python skills/codex-bridge/scripts/codex_bridge.py \
  --resume-thread <thread_id> \
  --effort high \
  --prompt "Continue and output the complete final deliverable." \
  --output ./out.md
```

## Available Built-In Roles (`--role`)

`general` (default), `architect`, `reviewer`, `auditor`, `red_team`, `security`, `spec_writer`. Override cleanly with `--system-prompt "..."` for any specialized domain.

## Guardrails

- **Never use `codex exec resume --last`**: parallel calls race on `--last`. Always resume an exact `thread_id`.
- **Do not pass `--sandbox` or `-C` to `codex exec resume`**: the wrapper handles CLI flag differences automatically.
- **No hardcoded secrets**: credentials must never be placed in prompts, outputs, or committed files.
