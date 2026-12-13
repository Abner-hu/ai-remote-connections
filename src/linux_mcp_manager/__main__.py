"""python -m linux_mcp_manager — stdio MCP server, or vault CLI subcommands."""

from __future__ import annotations

from linux_mcp_manager import load_remote_connections


def main() -> None:
    load_remote_connections().main()


if __name__ == "__main__":
    main()
