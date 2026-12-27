---
name: codex-dot-bridge
description: >-
  Connect external scripts, Antigravity, or OpenAI-compatible clients to
  OpenAI Dots (always-on ChatGPT background agents) via the official MCP Events
  Webhook protocol using `uezo/dots-bridge`. Includes environment doctor,
  sanitized config template generation, secret-leak checks, and a proxy-aware
  OpenAI-compatible `/v1/chat/completions` client helper.
---

# Codex Dot Bridge Skill (`codex-dot-bridge`)

OpenAI Dots do not expose a direct public CLI/API endpoint for `codex exec` to message an existing Dot directly. The official programmatic integration route is **MCP Events (Webhook delivery)**, implemented cleanly by the open-source MIT project [`uezo/dots-bridge`](https://github.com/uezo/dots-bridge).

See [architecture.md](./references/architecture.md) for the full protocol flow, tunnel options, proxy notes, and alternatives matrix.

## Script Entry Point

Use [dot_ctl.py](./scripts/dot_ctl.py) (or `llm-dot-ctl` if installed via `pip install -e .`). If the skill folder is copied outside the repository, install the package with `pip install -e .` or set `LLM_CODEX_BRIDGE_HOME` to the repository root.

### 1. Environment Check (`doctor`)

```bash
python skills/codex-dot-bridge/scripts/dot_ctl.py doctor
```

Checks Python `>= 3.11`, `dots-bridge` CLI installation, tunnel CLIs (`cloudflared` / `ngrok`), detected local proxy, and whether expected environment variables are set (never prints secret values).

### 2. Generate a Sanitized Config Template (`init-config`)

```bash
python skills/codex-dot-bridge/scripts/dot_ctl.py init-config \
  --public-url https://YOUR-TUNNEL-DOMAIN.example \
  --output ./bridge.toml.local
```

Creates a template with placeholder keys only. Keep real `bridge.toml` and `.env` files untracked and pass secrets via environment variables (`DOTS_BRIDGE_OWNER_KEY`, `DOTS_BRIDGE_API_KEY`, `DOTS_BRIDGE_STORAGE_KEY`).

### 3. Scan Config/Env Files for Accidental Secrets (`check-config`)

```bash
python skills/codex-dot-bridge/scripts/dot_ctl.py check-config --file ./bridge.toml.local
```

Reports only line numbers, key names, and status — never prints secret values.

### 4. Send a Prompt via the Bridge's OpenAI-Compatible Endpoint (`chat`)

```bash
# Set DOTS_BRIDGE_API_KEY in your shell environment first (do not hardcode).
python skills/codex-dot-bridge/scripts/dot_ctl.py chat \
  --api-url http://127.0.0.1:8766 \
  --prompt "Summarize today's open tasks." \
  --output ./dot-reply.json
```

Automatically bypasses the proxy for strict loopback hosts (`127.0.0.1` / `localhost` / `::1`) using an explicit empty `ProxyHandler({})`, blocks unsafe cross-origin redirects carrying `Authorization`, enforces `--total-timeout`, defaults `--net-retries` to `0`, and recursively redacts credential patterns from responses.

### 5. Experimental Zero-Tunnel Fallback (`tui_dot.py`, Windows ConPTY)

When `uezo/dots-bridge` and a public HTTPS tunnel are not yet configured, Windows users already signed into Codex CLI can invoke `/dot` interactively through ConPTY:

```bash
python skills/codex-dot-bridge/scripts/tui_dot.py \
  --workdir . \
  --prompt "Do a brief read-only review of https://github.com/ai-v5/LLMCodexBridge" \
  --output ./dot-reply.md
```

Only captures and redacts the new `dot │` reply emitted after sending the prompt (never echoes unrelated prior conversation history). Treat this as an experimental fallback; prefer `uezo/dots-bridge` (MCP Events) for durable automation.

## Upstream `uezo/dots-bridge` Setup Summary

1. Install upstream (Python 3.11+):
   ```bash
   git clone https://github.com/uezo/dots-bridge.git
   cd dots-bridge
   python -m pip install -e .
   ```
2. Expose local port `8765` over public HTTPS using `cloudflared` or `ngrok`.
3. Initialize and run `dots-bridge` with that public HTTPS URL.
   - If your host requires a proxy to reach OpenAI webhook callbacks, set `HTTP_PROXY` / `HTTPS_PROXY` in the process environment before launching `dots-bridge serve`.
4. Register `https://<YOUR-TUNNEL-DOMAIN>/mcp` as the MCP endpoint in your OpenAI Dots / ChatGPT plugin configuration and subscribe the Dot to events.

## Guardrails

- **No UI scraping / session-cookie hacks**: do not automate browser cookies or bypass auth/CAPTCHA prompts.
- **No committed secrets or real tunnel hostnames**: keep `bridge.toml`, `.env`, `.data/`, and SQLite state strictly untracked.
- **Separate local vs. cloud responsibilities**: use `codex-bridge` (`codex exec`) for fast local code reviews/reasoning, and `codex-dot-bridge` only when you specifically need to trigger or message a persistent OpenAI Dot.
