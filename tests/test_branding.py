from __future__ import annotations

import json
from pathlib import Path

from remote_connections import (
    GUI_EXE_NAME,
    GUI_NAME,
    MCP_EXE_NAME,
    MCP_SERVER_ID,
    PRODUCT_NAME,
)
from remote_connections.libs.mcp_server import INSTRUCTIONS, create_server

ROOT = Path(__file__).resolve().parents[1]


def test_product_and_exe_names():
    assert PRODUCT_NAME == "AI Remote Connections"
    assert GUI_NAME == "Authentication"
    assert MCP_SERVER_ID == "remote-connections"
    assert MCP_EXE_NAME == "remote-connections.exe"
    assert GUI_EXE_NAME == "authentication.exe"


def test_mcp_server_id_and_instructions_use_new_names():
    server = create_server()
    assert server.name == MCP_SERVER_ID
    assert PRODUCT_NAME in INSTRUCTIONS
    assert GUI_NAME in INSTRUCTIONS
    assert GUI_EXE_NAME in INSTRUCTIONS
    assert "linux-mcp-credentials" not in INSTRUCTIONS


def test_mcp_json_uses_remote_connections():
    for rel in (
        "mcp.json",
        ".cursor/mcp.json",
        "examples/cursor.mcp.json",
        "examples/cursor.mcp.nuitka.json",
        "examples/cursor.mcp.msi.json",
    ):
        payload = json.loads((ROOT / rel).read_text(encoding="utf-8"))
        assert "remote-connections" in payload["mcpServers"]
        assert "linux-mcp-manager" not in payload["mcpServers"]
    nuitka = json.loads((ROOT / "examples/cursor.mcp.nuitka.json").read_text(encoding="utf-8"))
    command = nuitka["mcpServers"]["remote-connections"]["command"]
    assert command.endswith("remote-connections.exe")
    assert "linux-mcp-manager.exe" not in command
