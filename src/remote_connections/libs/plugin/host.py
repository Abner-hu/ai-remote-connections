"""Shared MCP helpers for protocol plugins. Never prints secrets."""

from __future__ import annotations

import logging
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from remote_connections.libs.ai_auth import authorize
from remote_connections.libs.plugin.base import ProtocolError
from remote_connections.libs.ssh_ops import SshError
from remote_connections.libs.totp import InvalidTotp
from remote_connections.libs.vault import Vault, VaultError

log = logging.getLogger("remote_connections")


def get_vault() -> Vault:
    return Vault()


def raise_tool(exc: BaseException) -> None:
    if isinstance(exc, InvalidTotp):
        raise ToolError(str(exc)) from None
    if isinstance(exc, (VaultError, SshError, ProtocolError, ToolError)):
        raise ToolError(str(exc)) from None
    log.exception("Internal error")
    raise ToolError(f"Internal error: {type(exc).__name__}") from None


def gated_record(
    credential_name: str,
    totp: str | None = None,
    tool: str = "connect",
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """totp from chat is ignored; one-time vs multi-use in the credential window is consent."""
    del totp
    vault = get_vault()
    public = vault.get_public(credential_name)
    prompt = authorize(
        credential_name=credential_name,
        tool=tool,
        host=str(public.get("host") or ""),
        username=str(public.get("username") or ""),
    )
    if prompt:
        return None, prompt
    return vault.get_record(credential_name), None
