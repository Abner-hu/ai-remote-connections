"""SSH protocol plugin. Wraps existing Paramiko ops; results never include secrets.

MCP/Paramiko are imported only when tools are registered so the Qt GUI can start.
"""

from __future__ import annotations

from typing import Any

from remote_connections.libs.plugin.base import ProtocolPlugin


class SshPlugin(ProtocolPlugin):
    id = "ssh"
    title = "SSH"
    description = "Connect to Linux hosts over SSH (test, run, processes, services, disk, memory, file read)."
    default_enabled = True
    default_port = 22

    def register_mcp_tools(self, mcp: Any) -> None:
        from mcp_types import ToolAnnotations

        from remote_connections.libs.plugin.host import gated_record, raise_tool
        from remote_connections.libs.protocols.ssh_client import (
            disk_usage,
            list_processes,
            list_services,
            memory_usage,
            read_file,
            run_command,
            test_connection,
        )

        @mcp.tool(
            name="ssh_test",
            description="Connect with a stored credential over SSH. Approve one-time vs multi-use in the credential window, not chat. No secrets.",
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
        )
        def ssh_test(credential_name: str, totp: str | None = None) -> dict[str, Any]:
            try:
                record, prompt = gated_record(credential_name, totp, tool="ssh_test")
                if prompt:
                    return prompt
                assert record is not None
                return test_connection(record)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise

        @mcp.tool(
            name="ssh_run",
            description="Run a command on the Linux host over SSH. Approve one-time vs multi-use in the credential window, not chat.",
            annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True),
        )
        def ssh_run(
            credential_name: str,
            command: str,
            timeout_seconds: int = 20,
            totp: str | None = None,
        ) -> dict[str, Any]:
            try:
                timeout = max(1, min(int(timeout_seconds), 120))
                record, prompt = gated_record(credential_name, totp, tool="ssh_run")
                if prompt:
                    return prompt
                assert record is not None
                return run_command(record, command, timeout=timeout)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise

        @mcp.tool(
            name="linux_processes",
            description="List top processes on the host (ps aux). Grant in the credential window. SSH plugin.",
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
        )
        def linux_processes(credential_name: str, totp: str | None = None) -> dict[str, Any]:
            try:
                record, prompt = gated_record(credential_name, totp, tool="linux_processes")
                if prompt:
                    return prompt
                assert record is not None
                return list_processes(record)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise

        @mcp.tool(
            name="linux_services",
            description="List running services (systemctl, with service --status-all fallback). Grant in the credential window. SSH plugin.",
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
        )
        def linux_services(credential_name: str, totp: str | None = None) -> dict[str, Any]:
            try:
                record, prompt = gated_record(credential_name, totp, tool="linux_services")
                if prompt:
                    return prompt
                assert record is not None
                return list_services(record)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise

        @mcp.tool(
            name="linux_disk",
            description="Show disk usage (df -hT). Grant in the credential window. SSH plugin.",
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
        )
        def linux_disk(credential_name: str, totp: str | None = None) -> dict[str, Any]:
            try:
                record, prompt = gated_record(credential_name, totp, tool="linux_disk")
                if prompt:
                    return prompt
                assert record is not None
                return disk_usage(record)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise

        @mcp.tool(
            name="linux_memory",
            description="Show memory usage (free -h and /proc/meminfo). Grant in the credential window. SSH plugin.",
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
        )
        def linux_memory(credential_name: str, totp: str | None = None) -> dict[str, Any]:
            try:
                record, prompt = gated_record(credential_name, totp, tool="linux_memory")
                if prompt:
                    return prompt
                assert record is not None
                return memory_usage(record)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise

        @mcp.tool(
            name="linux_read_file",
            description=(
                "Read a small absolute path on the remote host over SSH. Refuses shadow files, "
                "private keys, and .ssh private material. Grant in the credential window. Does not dump vault secrets."
            ),
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True),
        )
        def linux_read_file(
            credential_name: str,
            path: str,
            totp: str | None = None,
        ) -> dict[str, Any]:
            try:
                record, prompt = gated_record(credential_name, totp, tool="linux_read_file")
                if prompt:
                    return prompt
                assert record is not None
                return read_file(record, path)
            except Exception as extra:  # noqa: BLE001
                raise_tool(extra)
                raise
