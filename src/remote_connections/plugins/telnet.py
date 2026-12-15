"""Telnet protocol plugin. Registers MCP tools over the Telnet client; results never include secrets."""

from __future__ import annotations

from typing import Any

from remote_connections.libs.plugin.base import ProtocolPlugin


class TelnetPlugin(ProtocolPlugin):
    id = "telnet"
    title = "Telnet"
    description = "Connect over Telnet (test banner, send a command). Same load path as SSH."
    default_enabled = True
    default_port = 23

    def register_mcp_tools(self, mcp: Any) -> None:
        from mcp_types import ToolAnnotations

        from remote_connections.libs.plugin.host import gated_record, raise_tool
        from remote_connections.libs.protocols.telnet_client import probe_connection, send_line

        @mcp.tool(
            name="telnet_test",
            description="Open a Telnet connection with a stored credential. Approve one-time vs multi-use in the credential window, not chat. No secrets.",
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
        )
        def telnet_test(credential_name: str, totp: str | None = None) -> dict[str, Any]:
            try:
                record, prompt = gated_record(credential_name, totp, tool="telnet_test")
                if prompt:
                    return prompt
                assert record is not None
                return probe_connection(record)
            except Exception as exc:  # noqa: BLE001
                raise_tool(exc)
                raise

        @mcp.tool(
            name="telnet_run",
            description="Send a line over Telnet using a stored credential. Approve one-time vs multi-use in the credential window, not chat.",
            annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True),
        )
        def telnet_run(
            credential_name: str,
            command: str,
            timeout_seconds: int = 20,
            totp: str | None = None,
        ) -> dict[str, Any]:
            try:
                timeout = max(1, min(int(timeout_seconds), 120))
                record, prompt = gated_record(credential_name, totp, tool="telnet_run")
                if prompt:
                    return prompt
                assert record is not None
                return send_line(record, command, timeout=timeout)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise
