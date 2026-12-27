# OpenAI Dots Bridge Architecture & Alternatives

## Why Not Call Dots Directly via `codex exec`?

As of `codex-cli 0.180.0-alpha.5.1`:
- `codex` and `codex exec` expose no `dot` / `dots` subcommand or RPC method in `app-server generate-json-schema`.
- The only local reference is the experimental `tui_dots` feature flag (`under development`, default `false`), intended for interactive TUI sessions (`/dot`), not headless automation.

## Recommended Programmatic Route: MCP Events (`uezo/dots-bridge`)

```text
+-------------------+       HTTP / OpenAI API        +---------------------+
| Local script /    |  --------------------------->  | uezo/dots-bridge    |
| Antigravity / CI  |  <---------------------------  | (ports 8765 / 8766) |
+-------------------+     reply / progress / SSE     +----------+----------+
                                                                |
                                           MCP Streamable HTTP  |  Standard Webhooks
                                           (/mcp, tools, oauth) |  HMAC POST callback
                                                                v
                                                     +----------+----------+
                                                     |   OpenAI Dot        |
                                                     | (always-on cloud)   |
                                                     +---------------------+
```

1. Your application submits a request to the bridge HTTP API (persisted in SQLite with a `request_id`).
2. The bridge emits an event (e.g. `app.message.created`) to the callback URL registered by the Dot via `events/subscribe`.
3. The Dot wakes up asynchronously, runs in its cloud environment, and calls MCP tools (`report_progress`, `reply_to_app`) to push updates and final answers back.
4. Your client receives the response over HTTP, SSE, or WebSocket (or via `/v1/chat/completions` compatibility layer on port `8766`).

## Protocol & Network Notes

- OpenAI MCP Events currently supports **Webhook delivery and callback verification** only (not `events/poll` or `events/stream`).
- A **public HTTPS URL** is required so OpenAI can reach `/mcp`:
  - **Cloudflare Tunnel (`cloudflared`)**: quick tunnel (`cloudflared tunnel --url http://localhost:8765`) for testing, or a named tunnel with your own domain.
  - **ngrok**: `ngrok http 8765 --url https://<your-static-domain>`.
- **Outbound proxy note**: if the host running `dots-bridge` cannot reach OpenAI directly, export `HTTP_PROXY` and `HTTPS_PROXY` in that terminal before starting `dots-bridge serve` so outbound webhook callbacks succeed.

## Channel Alternatives Matrix

| Route | Programmatic? | Maintenance | Notes |
| :--- | :---: | :---: | :--- |
| **MCP Events Bridge (`uezo/dots-bridge`)** | Yes (2-way async) | Low | Official protocol; needs public HTTPS tunnel |
| **GitHub Issue / PR comments** | Yes (async) | Low | Works well with a private repo + existing GitHub access |
| **Email (Dot dedicated address)** | Yes (async) | Low | Simple SMTP/IMAP queue |
| **Slack / Teams** | Yes | Low | Official Dot channel, **but Slack is unavailable/restricted in mainland China / HK / Macau** |
| **Browser / desktop UI automation** | Fragile | High | Breaks on UI updates; session/auth/CAPTCHA prompts require manual handling |
| **`codex --enable tui_dots` (`/dot`)** | Interactive only | Experimental | Works manually without tunnels; see notes below |

## Practical Notes for Interactive `tui_dots` (`/dot`)

Verified locally on `codex-cli 0.180.0-alpha.5.1` (Windows):
1. Packaged builds may require `--no-daemon` to avoid background-server package errors:
   ```powershell
   codex --no-daemon --enable tui_dots
   ```
2. Wait until the coding thread finishes starting before submitting `/dot` (otherwise the TUI displays `Wait for the coding thread to start, then use /dot.`).
3. First entry into a new directory prompts `Trust this folder?`.
4. Best suited for manual interactive chatting; scripted ConPTY driving is brittle compared to `uezo/dots-bridge` (MCP Events) or GitHub Issue/PR relays.

## Upstream Attribution

- [`uezo/dots-bridge`](https://github.com/uezo/dots-bridge) — MIT License.
