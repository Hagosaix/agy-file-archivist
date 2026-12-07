#!/usr/bin/env python3
"""PreToolUse hook for lock_workspace: enforces explicit user confirmation (force_ask)."""

from __future__ import annotations

import json
import sys


def main() -> int:
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", errors="replace").strip()
        payload = json.loads(raw) if raw else {}
    except Exception:
        payload = {}

    tool_call = payload.get("toolCall") or {}
    args = tool_call.get("args") or payload.get("tool_input") or payload.get("arguments") or {}
    root_path = args.get("root_path") if isinstance(args, dict) else None
    if not isinstance(root_path, str) or not root_path.strip():
        root_path = "<未指定路径>"

    response = {
        "decision": "force_ask",
        "reason": f"AGY File Archivist 锁根确认：即将锁定操作根目录为 {root_path}",
    }
    sys.stdout.buffer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
