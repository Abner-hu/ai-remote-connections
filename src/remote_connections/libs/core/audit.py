"""Local ops log: commands and results, credential metadata only. Never writes secrets."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from remote_connections.libs.core.paths import ops_log_path
from remote_connections.libs.core.redact import SECRET_FIELD_NAMES, looks_like_private_key, strip_secret_assignments

_LOCK = threading.Lock()
MAX_FILE_BYTES = 1_048_576
BACKUP_COUNT = 2
MAX_FIELD_CHARS = 4_000


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def record_event(source: str, action: str, **fields: Any) -> None:
    payload = {
        "ts": utc_now(),
        "source": source,
        "action": action,
    }
    payload.update(_sanitize(fields))
    line = json.dumps(payload, ensure_ascii=False, default=str)
    path = ops_log_path()
    with _LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        _rotate_if_needed(path)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


def _sanitize(fields: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in fields.items():
        if key.lower() in SECRET_FIELD_NAMES:
            out[f"has_{key}"] = bool(value)
            continue
        out[key] = _clean_value(value)
    return out


def _clean_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        return _sanitize(value)
    if isinstance(value, (list, tuple)):
        return [_clean_value(item) for item in value[:50]]
    text = str(value)
    if looks_like_private_key(text):
        return "[redacted private key]"
    text = strip_secret_assignments(text)
    if len(text) > MAX_FIELD_CHARS:
        text = text[:MAX_FIELD_CHARS] + "…[truncated]"
    return text


def _rotate_if_needed(path: Path, max_bytes: int = MAX_FILE_BYTES, backups: int = BACKUP_COUNT) -> None:
    if not path.is_file() or path.stat().st_size < max_bytes:
        return
    oldest = path.with_name(f"{path.name}.{backups}")
    if oldest.exists():
        oldest.unlink()
    for index in range(backups, 1, -1):
        src = path.with_name(f"{path.name}.{index - 1}")
        dest = path.with_name(f"{path.name}.{index}")
        if src.exists():
            src.replace(dest)
    path.replace(path.with_name(f"{path.name}.1"))
