"""AI connection history shown on the 连接 tab. Whitelisted fields only; never secrets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from remote_connections.libs.core.audit import record_event, utc_now
from remote_connections.libs.core.paths import history_path

MAX_HISTORY_LINES = 400


def append_history(entry: dict[str, Any]) -> None:
    payload = {
        "ts": entry.get("ts") or utc_now(),
        "credential_name": entry.get("credential_name") or "",
        "host": entry.get("host") or "",
        "username": entry.get("username") or "",
        "tool": entry.get("tool") or "",
        "grant_mode": entry.get("grant_mode") or "",
        "result": entry.get("result") or "",
    }
    path = history_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(payload, ensure_ascii=False)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    _trim_history(path)
    record_event("ai", "history", **payload)


def _trim_history(path: Path) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    if len(lines) <= MAX_HISTORY_LINES:
        return
    path.write_text("\n".join(lines[-MAX_HISTORY_LINES:]) + "\n", encoding="utf-8")


def list_history() -> list[dict[str, Any]]:
    path = history_path()
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    rows.reverse()
    return rows
