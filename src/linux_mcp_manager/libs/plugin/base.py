"""Protocol plugin interface. Plugins must never return vault secret values."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class ProtocolError(Exception):
    """User-facing protocol error. Messages must not contain secret values."""


class ProtocolPlugin(ABC):
    id: str
    title: str
    description: str
    default_enabled: bool = True
    default_port: int = 22

    @abstractmethod
    def register_mcp_tools(self, mcp: Any) -> None:
        """Register this protocol's tools on a running MCP server."""

    def public_info(self, enabled: bool) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "enabled": enabled,
            "default_port": self.default_port,
        }
