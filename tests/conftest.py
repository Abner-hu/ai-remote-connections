from __future__ import annotations

import pytest

from remote_connections.libs.vault.key_store import reset_key_store_cache
from remote_connections.libs.auth.totp import reset_totp_cache


@pytest.fixture(autouse=True)
def isolated_vault(tmp_path, monkeypatch):
    monkeypatch.setenv("LINUX_MCP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("LINUX_MCP_KEY_STORE", "memory")
    monkeypatch.setenv("LINUX_MCP_NO_GUI_LAUNCH", "1")
    monkeypatch.setenv("LINUX_MCP_AUTH_WAIT_SECONDS", "0.15")
    monkeypatch.delenv("LINUX_MCP_VAULT_PASSPHRASE", raising=False)
    monkeypatch.delenv("LINUX_MCP_TOTP_SECRET", raising=False)
    monkeypatch.delenv("LINUX_MCP_OTP_SECRET", raising=False)
    reset_key_store_cache()
    reset_totp_cache()
    yield tmp_path
    reset_key_store_cache()
    reset_totp_cache()
