from __future__ import annotations

import json

import pytest

from remote_connections.libs.mcp_server import create_server
from remote_connections.libs.vault.store import Vault


EXPECTED_TOOLS = {
    "vault_status",
    "credentials_add",
    "credentials_list",
    "credentials_update",
    "credentials_delete",
    "plugins_list",
    "plugins_set_enabled",
    "ssh_test",
    "ssh_run",
    "linux_processes",
    "linux_services",
    "linux_disk",
    "linux_memory",
    "linux_read_file",
    "telnet_test",
    "telnet_run",
}


def test_server_registers_tools():
    server = create_server()
    names = {tool.name for tool in server._tool_manager.list_tools()}
    assert EXPECTED_TOOLS <= names


def test_import_does_not_write_stdout(capsys):
    create_server()
    captured = capsys.readouterr()
    assert captured.out == ""


def test_credentials_tools_roundtrip_without_secrets():
    vault = Vault()
    public = vault.add(name="lab", host="127.0.0.1", username="lab", password="lab-password-value")
    dumped = json.dumps(public)
    assert "lab-password-value" not in dumped
    listed = json.dumps(vault.list_credentials())
    assert "lab-password-value" not in listed


def _structured(result) -> dict:
    payload = result.structured_content
    assert isinstance(payload, dict)
    return payload


@pytest.mark.anyio
async def test_vault_status_includes_totp_metadata():
    server = create_server()
    payload = _structured(await server.call_tool("vault_status", {}))
    assert payload["totp_period_seconds"] == 30
    assert payload["totp_digits"] == 6
    assert payload["totp_enrolled"] is False


@pytest.mark.anyio
async def test_ssh_test_prompts_when_totp_not_enrolled(isolated_vault):
    Vault().add(name="lab", host="127.0.0.1", username="lab", password="lab-password-value")
    server = create_server()
    payload = _structured(await server.call_tool("ssh_test", {"credential_name": "lab"}))
    assert payload["ok"] is False
    assert payload["needs_gui"] is True
    assert payload["needs_totp"] is False
    assert payload["reason"] == "not_enrolled"
    dumped = json.dumps(payload)
    assert "lab-password-value" not in dumped
    assert "Do not ask for TOTP in chat" in payload["prompt"]


@pytest.mark.anyio
async def test_ssh_test_waits_on_credential_window(isolated_vault, monkeypatch):
    from remote_connections.libs.auth.totp import reset_totp_cache

    monkeypatch.setenv("LINUX_MCP_TOTP_SECRET", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    reset_totp_cache()
    Vault().add(name="lab", host="127.0.0.1", username="lab", password="lab-password-value")
    server = create_server()
    payload = _structured(await server.call_tool("ssh_test", {"credential_name": "lab"}))
    assert payload["needs_gui"] is True
    assert payload["needs_totp"] is False
    assert payload["reason"] == "timeout"
    assert "Do not ask for TOTP in chat" in payload["prompt"]


@pytest.mark.anyio
async def test_ssh_test_ignores_chat_totp_and_uses_gui_reply(isolated_vault, monkeypatch):
    from remote_connections.libs.auth.totp import reset_totp_cache

    monkeypatch.setenv("LINUX_MCP_TOTP_SECRET", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    reset_totp_cache()
    Vault().add(name="lab", host="127.0.0.1", username="lab", password="lab-password-value")
    monkeypatch.setattr(
        "remote_connections.libs.auth.authorize.wait_for_reply",
        lambda _request_id, _timeout: {
            "ok": True,
            "grant_mode": "once",
            "cancelled": False,
        },
    )
    monkeypatch.setattr(
        "remote_connections.libs.protocols.ssh_client.test_connection",
        lambda record: {
            "ok": True,
            "connected": True,
            "host": record["host"],
            "username": record["username"],
        },
    )
    server = create_server()
    payload = _structured(
        await server.call_tool("ssh_test", {"credential_name": "lab", "totp": "000000"})
    )
    assert payload["ok"] is True
    assert payload["connected"] is True
    dumped = json.dumps(payload)
    assert "lab-password-value" not in dumped
    assert "000000" not in dumped
