from __future__ import annotations

import json
import sys

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@pytest.mark.anyio
async def test_stdio_initialize_and_credentials_hide_secrets(isolated_vault, monkeypatch):
    monkeypatch.setenv("LINUX_MCP_DATA_DIR", str(isolated_vault))
    monkeypatch.setenv("LINUX_MCP_KEY_STORE", "memory")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "remote_connections"],
        env={
            "LINUX_MCP_DATA_DIR": str(isolated_vault),
            "LINUX_MCP_KEY_STORE": "memory",
            "PYTHONUTF8": "1",
        },
    )
    secret = "super-secret-password-xyz"
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            listed = await session.list_tools()
            names = {tool.name for tool in listed.tools}
            assert "credentials_add" in names
            assert "ssh_test" in names
            assert "plugins_list" in names
            assert "telnet_test" in names
            result = await session.call_tool(
                "credentials_add",
                {
                    "name": "lab",
                    "host": "10.0.0.9",
                    "username": "ops",
                    "password": secret,
                },
            )
            payload = json.dumps(
                [block.model_dump() if hasattr(block, "model_dump") else str(block) for block in result.content]
            )
            if result.structured_content is not None:
                payload += json.dumps(result.structured_content)
            assert secret not in payload
            listed_creds = await session.call_tool("credentials_list", {})
            listed_payload = json.dumps(
                [block.model_dump() if hasattr(block, "model_dump") else str(block) for block in listed_creds.content]
            )
            if listed_creds.structured_content is not None:
                listed_payload += json.dumps(listed_creds.structured_content)
            assert secret not in listed_payload
            assert "lab" in listed_payload
