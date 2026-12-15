"""Stored AI connection grants (one-time / multi-use). Modes only; never TOTP or secrets."""

from __future__ import annotations

import json
from typing import Any

from remote_connections.libs.core.audit import record_event, utc_now
from remote_connections.libs.core.paths import grants_path

GRANT_ONCE = "once"
GRANT_MULTI = "multi"
GRANT_MODES = (GRANT_ONCE, GRANT_MULTI)


def load_grants() -> dict[str, Any]:
    path = grants_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    grants = data.get("grants") if isinstance(data, dict) else None
    return grants if isinstance(grants, dict) else {}


def _persist_grants(grants: dict[str, Any]) -> None:
    path = grants_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"grants": grants}, indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def save_grant(credential_name: str, mode: str) -> None:
    if mode not in GRANT_MODES:
        return
    grants = load_grants()
    grants[credential_name] = {"mode": mode, "updated_at": utc_now()}
    _persist_grants(grants)


def clear_grant(credential_name: str) -> bool:
    """Turn off a stored grant (including multi-use skip). Next AI call asks again."""
    grants = load_grants()
    if credential_name not in grants:
        return False
    grants.pop(credential_name, None)
    _persist_grants(grants)
    record_event("ai", "grant_cleared", credential_name=credential_name)
    return True


def grant_mode_for(credential_name: str) -> str | None:
    entry = load_grants().get(credential_name)
    if not isinstance(entry, dict):
        return None
    mode = entry.get("mode")
    return mode if mode in GRANT_MODES else None


def list_grants() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name, entry in sorted(load_grants().items()):
        if not isinstance(entry, dict):
            continue
        mode = entry.get("mode")
        if mode not in GRANT_MODES:
            continue
        rows.append(
            {
                "credential_name": name,
                "mode": mode,
                "updated_at": str(entry.get("updated_at") or ""),
            }
        )
    return rows
