"""Discover and enable protocol plugins. State file contains no secrets.

Listing plugins must not import MCP or Paramiko so the Qt credentials exe can start.
"""

from __future__ import annotations

import importlib
import json
import logging
from typing import Any

from remote_connections.libs.core.paths import plugins_state_path
from remote_connections.libs.plugin.base import ProtocolPlugin
from remote_connections.libs.vault.store import VaultError

log = logging.getLogger("remote_connections.plugins")

# Metadata only. Implementation modules are imported when MCP tools are registered.
PLUGIN_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "ssh",
        "title": "SSH",
        "description": "Connect to Linux hosts over SSH (test, run, processes, services, disk, memory, file read).",
        "default_enabled": True,
        "default_port": 22,
        "impl": "remote_connections.plugins.ssh:SshPlugin",
    },
    {
        "id": "telnet",
        "title": "Telnet",
        "description": "Connect over Telnet (test banner, send a command). Same load path as SSH.",
        "default_enabled": True,
        "default_port": 23,
        "impl": "remote_connections.plugins.telnet:TelnetPlugin",
    },
)


def _public_info(spec: dict[str, Any], enabled: bool) -> dict[str, Any]:
    return {
        "id": spec["id"],
        "title": spec["title"],
        "description": spec["description"],
        "enabled": enabled,
        "default_port": spec["default_port"],
    }


def _load_class(spec: dict[str, Any]) -> type[ProtocolPlugin]:
    module_name, class_name = str(spec["impl"]).split(":", 1)
    module = importlib.import_module(module_name)
    return getattr(module, class_name)


def available_plugins() -> list[ProtocolPlugin]:
    return [_load_class(spec)() for spec in PLUGIN_CATALOG]


def _default_enabled() -> dict[str, bool]:
    return {spec["id"]: bool(spec["default_enabled"]) for spec in PLUGIN_CATALOG}


def load_enabled_map() -> dict[str, bool]:
    enabled = _default_enabled()
    path = plugins_state_path()
    if not path.exists():
        return enabled
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        log.info("Plugin state file is unreadable; using defaults.")
        return enabled
    stored = data.get("enabled") if isinstance(data, dict) else None
    if not isinstance(stored, dict):
        return enabled
    known = {spec["id"] for spec in PLUGIN_CATALOG}
    for key, value in stored.items():
        if key in known and isinstance(value, bool):
            enabled[key] = value
    return enabled


def save_enabled_map(enabled: dict[str, bool]) -> dict[str, bool]:
    known = {spec["id"] for spec in PLUGIN_CATALOG}
    cleaned = {key: bool(value) for key, value in enabled.items() if key in known}
    merged = _default_enabled()
    merged.update(cleaned)
    path = plugins_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"enabled": merged}, indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return merged


def set_plugin_enabled(plugin_id: str, enabled: bool) -> dict[str, Any]:
    specs = {spec["id"]: spec for spec in PLUGIN_CATALOG}
    if plugin_id not in specs:
        raise VaultError(f"Unknown plugin {plugin_id!r}.")
    current = load_enabled_map()
    current[plugin_id] = bool(enabled)
    saved = save_enabled_map(current)
    return _public_info(specs[plugin_id], saved[plugin_id])


def list_plugin_states() -> list[dict[str, Any]]:
    enabled = load_enabled_map()
    return [
        _public_info(spec, enabled.get(spec["id"], bool(spec["default_enabled"])))
        for spec in PLUGIN_CATALOG
    ]


def iter_enabled() -> list[ProtocolPlugin]:
    enabled = load_enabled_map()
    plugins: list[ProtocolPlugin] = []
    for spec in PLUGIN_CATALOG:
        if enabled.get(spec["id"], bool(spec["default_enabled"])):
            plugins.append(_load_class(spec)())
    return plugins
