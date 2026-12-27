#!/usr/bin/env python3
"""Zero-install wrapper entrypoint for the experimental tui-dot ConPTY helper."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _bootstrap_src() -> None:
    env_home = os.environ.get("LLM_CODEX_BRIDGE_HOME", "").strip()
    candidates = []
    if env_home:
        candidates.append(Path(env_home) / "src")
    candidates.append(Path(__file__).resolve().parents[3] / "src")
    for src_dir in candidates:
        if src_dir.is_dir() and str(src_dir) not in sys.path:
            sys.path.insert(0, str(src_dir))
            break


if __name__ == "__main__":
    _bootstrap_src()
    from llm_codex_bridge.tui_dot import main

    raise SystemExit(main())
