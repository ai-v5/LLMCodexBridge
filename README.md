# LLMCodexBridge

轻量、脱敏、零运行时依赖的 **OpenAI Codex CLI** 与 **OpenAI Dots（MCP Events Bridge）** 封装仓库，提供可直接安装到 **Antigravity** 与 **Codex** 的 Agent Skills 与辅助 CLI。

Lightweight, sanitized, zero-dependency Agent Skills and CLI helpers for local **OpenAI Codex CLI** and **OpenAI Dots** (via the official **MCP Events Webhook** protocol and [`uezo/dots-bridge`](https://github.com/uezo/dots-bridge)).

---

## 包含内容 / What's Included

1. **`codex-bridge`**（本地 Codex CLI 非交互桥接）
   - 默认 `gpt-6.3-astra`、`--service-tier fast`（初始 `exec` 和 `exec resume` 均保持 fast tier）
   - 长超时（默认单 leg `1200s` / 总计 `3600s`）+ 按精确 `thread_id` 自动续跑（禁止竞争不安全的 `--last`）
   - 临时网络/代理断连退避重试（`--net-retries`）
   - 支持 `--output-schema` 在 `exec` 与 `resume` 全链路强制 JSON 结构化输出
   - Prompt 一律走 `stdin`（`-`），自动探测环境变量 / Windows WinINet 代理
   - 凭据/JWT/Cookie 自动脱敏、原子写入 `.tmp -> final`、`.meta.json` 审计元数据

2. **`codex-dot-bridge`**（OpenAI Dots 常驻智能体桥接）
   - 针对 `codex exec` 目前无法直接调用 OpenAI Dot 的现状，提供基于官方 **MCP Events Webhook** 的接入 Skill 与辅助 CLI（对接开源 MIT 项目 [`uezo/dots-bridge`](https://github.com/uezo/dots-bridge)）
   - `doctor`：检测 Python `>= 3.11`、`dots-bridge` CLI、`cloudflared` / `ngrok`、本地代理与环境变量存在性（**不打印任何敏感值**）
   - `init-config`：生成仅含占位符的脱敏配置模板
   - `check-config`：扫描配置文件中疑似泄露的密钥（仅输出行号与键名，不回显值）
   - `chat`：调用 `dots-bridge` 暴露的 OpenAI 兼容 `/v1/chat/completions` 接口（严格校验回环 host 并显式 `ProxyHandler({})` 直连、阻止带认证头的跨域重定向、全链路绝对超时、响应递归脱敏）
   - `tui_dot.py`（实验性 Windows ConPTY 零隧道方案）：复用本机已登录 Codex CLI 的 `--no-daemon --enable tui_dots` / `/dot` 派发任务并仅抽取新回复（不回显无关历史）

---

## 目录结构 / Structure

```text
LLMCodexBridge/
├── src/llm_codex_bridge/          # 核心包（零第三方依赖）
│   ├── sanitize.py                # 凭据/Token/JWT/私钥脱敏与检测
│   ├── proxy.py                   # 环境变量 / WinINet 动态代理探测
│   ├── codex_runner.py            # codex-bridge 核心实现
│   └── dot_ctl.py                 # codex-dot-bridge 辅助 CLI
├── skills/
│   ├── codex-bridge/              # 本地 Codex CLI Skill
│   │   ├── SKILL.md
│   │   └── scripts/codex_bridge.py
│   └── codex-dot-bridge/          # OpenAI Dots MCP Events Skill
│       ├── SKILL.md
│       ├── references/architecture.md
│       └── scripts/dot_ctl.py
├── examples/                      # 脱敏模板（无真实域名/密钥）
│   ├── dot-bridge.example.toml
│   └── verdict.schema.example.json
└── tests/                         # 离线单元测试
```

---

## 快速开始 / Quickstart

### 环境要求

- Python `>= 3.11`（无第三方运行时依赖）
- 使用 `codex-bridge` 需本机已安装 OpenAI Codex CLI（或设置 `CODEX_EXE`）
- 使用 `codex-dot-bridge` 需另行安装 [`uezo/dots-bridge`](https://github.com/uezo/dots-bridge) 并准备公网 HTTPS Tunnel（`cloudflared` 或 `ngrok`）

### 安装（可选）

```bash
python -m pip install -e .
```

也可以不安装，直接运行 `skills/*/scripts/*.py`。

### 自检

```bash
python skills/codex-bridge/scripts/codex_bridge.py --doctor
python skills/codex-dot-bridge/scripts/dot_ctl.py doctor
```

### 安装为 Skill

- **Antigravity（项目级）**：复制到项目根目录 `.agents/skills/<skill-name>`
- **Antigravity（全局）**：复制到 `~/.gemini/config/skills/<skill-name>`
- **Codex**：复制到 `~/.codex/skills/<skill-name>`

若将 `skills/*` 复制到仓库外，请先 `pip install -e .` 或设置环境变量 `LLM_CODEX_BRIDGE_HOME` 指向本仓库根目录。

---

## 安全与脱敏说明 / Sanitization & Safety

- 已移除所有机器绝对路径、用户名、邮箱、私有项目/比赛/领域提示词与硬编码代理端口。
- 仅保留通用工程角色（`general`、`architect`、`reviewer`、`auditor`、`red_team`、`security`、`spec_writer`），业务特定提示词请通过 `--system-prompt` 传入。
- `.gitignore` 默认忽略 `.env`、`bridge.toml`、`.data/`、`*.sqlite`、`*.attempt*.raw`、`*.meta.json` 等运行态与敏感文件。
- 所有回显与落盘结果都会经过 `sanitize.redact()` 脱敏。
- 本项目不实现、也不建议用网页 Cookie/爬虫或 UI 自动化绕过登录与风控访问 OpenAI Dots。

---

## 运行测试 / Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Attribution & License

- `LLMCodexBridge` is released under the **MIT License**.
- `codex-dot-bridge` integrates with [`uezo/dots-bridge`](https://github.com/uezo/dots-bridge) (MIT License), which is installed separately by the user.
