"""Local data paths. Vault material never lives in the git checkout."""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "remote-connections"


def data_dir() -> Path:
    override = os.environ.get("LINUX_MCP_DATA_DIR")
    if override:
        path = Path(override).expanduser()
    else:
        base = os.environ.get("APPDATA")
        if base:
            path = Path(base) / APP_NAME
        else:
            path = Path.home() / ".remote-connections"
    path.mkdir(parents=True, exist_ok=True)
    return path


def vault_path() -> Path:
    return data_dir() / "credentials.vault"


def vault_meta_path() -> Path:
    return data_dir() / "vault.meta.json"


def dpapi_key_path() -> Path:
    return data_dir() / "master.key.dpapi"


def known_hosts_path() -> Path:
    return data_dir() / "known_hosts"


def ops_log_path() -> Path:
    return data_dir() / "ops.log"


def totp_secret_path() -> Path:
    return data_dir() / "totp.secret"


def plugins_state_path() -> Path:
    return data_dir() / "plugins.json"


def gui_crash_log_path() -> Path:
    return data_dir() / "gui-crash.log"


def grants_path() -> Path:
    return data_dir() / "grants.json"


def history_path() -> Path:
    return data_dir() / "ai-history.jsonl"


def pending_dir() -> Path:
    path = data_dir() / "pending"
    path.mkdir(parents=True, exist_ok=True)
    return path


def gui_lock_path() -> Path:
    return data_dir() / "gui.lock"
