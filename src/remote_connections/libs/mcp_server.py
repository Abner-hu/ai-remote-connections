"""Stdio MCP server. Tool results never include vault secret values."""

from __future__ import annotations

import logging
import sys
from typing import Any

from mcp.server import MCPServer
from mcp_types import ToolAnnotations

from remote_connections import GUI_EXE_NAME, GUI_NAME, MCP_SERVER_ID, PRODUCT_NAME, __version__
from remote_connections.libs.plugin.host import get_vault, raise_tool
from remote_connections.libs.plugin.registry import iter_enabled, list_plugin_states, set_plugin_enabled
from remote_connections.libs.auth.totp import CODE_DIGITS, PERIOD_SECONDS, is_enrolled

log = logging.getLogger("remote_connections")

INSTRUCTIONS = f"""
{PRODUCT_NAME} talks to Linux hosts using named credentials stored in a
local encrypted vault. Connection protocols (SSH, Telnet, …) are loadable plugins.
Never put passwords, private keys, or passphrases in MCP client config, chat
responses, or logs.

Use credentials_add to store a secret once, then pass credential_name to protocol tools.
Tools that use a stored credential need approval in the {GUI_NAME} window — never TOTP
in chat. If a tool returns needs_gui, tell the user to open {GUI_NAME} ({GUI_EXE_NAME}).
On first use the app asks one-time vs multi-use; that choice is consent (no second TOTP
prompt). Multi-use later skips until they turn it off on the 连接 page. One-time is that
one connection; the next call asks again. If reason is not_enrolled, they must scan the
QR in that window first. Do not ask for TOTP codes in chat.
plugins_list / plugins_set_enabled manage protocol plugins. Restart the MCP server
after enabling a plugin so its tools load.
credentials_list and vault_status return metadata only — they never include secret values.
Do not echo passwords, keys, passphrases, or TOTP codes.
""".strip()


def create_server() -> MCPServer:
    mcp = MCPServer(
        MCP_SERVER_ID,
        version=__version__,
        instructions=INSTRUCTIONS,
        log_level="WARNING",
    )

    @mcp.tool(
        name="vault_status",
        description="Show vault location, key backend, credential names, TOTP enrollment, and plugins. Never returns secret values.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False),
    )
    def vault_status() -> dict[str, Any]:
        try:
            status = get_vault().status()
            status["totp_enrolled"] = is_enrolled()
            status["totp_period_seconds"] = PERIOD_SECONDS
            status["totp_digits"] = CODE_DIGITS
            status["plugins"] = list_plugin_states()
            return status
        except Exception as exc:  # noqa: BLE001
            raise_tool(exc)
            raise

    @mcp.tool(
        name="credentials_list",
        description="List named credentials (user, url, auth type). Secret values are never returned.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False),
    )
    def credentials_list() -> dict[str, Any]:
        try:
            items = get_vault().list_credentials()
            return {"credentials": items, "count": len(items)}
        except Exception as extra:  # noqa: BLE001
            raise_tool(extra)
            raise

    @mcp.tool(
        name="credentials_add",
        description=(
            "Store a named credential in the encrypted vault. "
            "Provide a password or a private key (inline or imported from private_key_path). "
            "Optional url and notes. The stored secret is never returned."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False),
    )
    def credentials_add(
        name: str,
        username: str,
        host: str | None = None,
        port: int | None = None,
        url: str | None = None,
        notes: str | None = None,
        password: str | None = None,
        private_key: str | None = None,
        private_key_path: str | None = None,
        passphrase: str | None = None,
    ) -> dict[str, Any]:
        try:
            return get_vault().add(
                name=name,
                host=host,
                username=username,
                port=port,
                url=url,
                notes=notes,
                password=password,
                private_key=private_key,
                private_key_path=private_key_path,
                passphrase=passphrase,
            )
        except Exception as extra:  # noqa: BLE001
            raise_tool(extra)
            raise

    @mcp.tool(
        name="credentials_update",
        description=(
            "Update a named credential. Omitted secret fields are left unchanged. "
            "Updated secrets are never returned."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False),
    )
    def credentials_update(
        name: str,
        host: str | None = None,
        username: str | None = None,
        port: int | None = None,
        url: str | None = None,
        notes: str | None = None,
        password: str | None = None,
        private_key: str | None = None,
        private_key_path: str | None = None,
        passphrase: str | None = None,
        clear_password: bool = False,
        clear_private_key: bool = False,
        clear_passphrase: bool = False,
    ) -> dict[str, Any]:
        try:
            return get_vault().update(
                name=name,
                host=host,
                username=username,
                port=port,
                url=url,
                notes=notes,
                password=password,
                private_key=private_key,
                private_key_path=private_key_path,
                passphrase=passphrase,
                clear_password=clear_password,
                clear_private_key=clear_private_key,
                clear_passphrase=clear_passphrase,
            )
        except Exception as extra:  # noqa: BLE001
            raise_tool(extra)
            raise

    @mcp.tool(
        name="credentials_delete",
        description="Delete a named credential from the vault. The secret is not returned.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False, idempotentHint=True),
    )
    def credentials_delete(name: str) -> dict[str, Any]:
        try:
            return get_vault().delete(name)
        except Exception as extra:  # noqa: BLE001
            raise_tool(extra)
            raise

    @mcp.tool(
        name="plugins_list",
        description="List loadable protocol plugins (SSH, Telnet, …) and whether each is enabled. No secrets.",
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False),
    )
    def plugins_list() -> dict[str, Any]:
        try:
            items = list_plugin_states()
            return {"plugins": items, "count": len(items)}
        except Exception as extra:  # noqa: BLE001
            raise_tool(extra)
            raise

    @mcp.tool(
        name="plugins_set_enabled",
        description=(
            "Enable or disable a protocol plugin (ssh, telnet, …). "
            "Restart the MCP server so tool lists pick up the change. No secrets."
        ),
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False),
    )
    def plugins_set_enabled(plugin_id: str, enabled: bool) -> dict[str, Any]:
        try:
            info = set_plugin_enabled(plugin_id, enabled)
            info["restart_required"] = True
            return info
        except Exception as extra:  # noqa: BLE001
            raise_tool(extra)
            raise

    for plugin in iter_enabled():
        plugin.register_mcp_tools(mcp)

    return mcp


def run() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    create_server().run(transport="stdio")
