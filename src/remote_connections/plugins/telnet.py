"""Telnet protocol plugin. Stdlib sockets only; output is secret-redacted."""

from __future__ import annotations

import socket
from typing import Any

from remote_connections.libs.audit import record_event
from remote_connections.libs.endpoint import resolve_endpoint
from remote_connections.libs.plugin.base import ProtocolError, ProtocolPlugin
from remote_connections.libs.redact import redact_text, secrets_from_record

DEFAULT_TIMEOUT = 20
MAX_OUTPUT_BYTES = 32_768


def _endpoint(record: dict[str, Any]) -> tuple[str, int]:
    host, port, _url, scheme = resolve_endpoint(
        host=record.get("host"),
        port=record.get("port"),
        url=record.get("url"),
        default_port=23,
    )
    if not host:
        raise ProtocolError("Credential has no host or URL for Telnet.")
    if scheme != "telnet":
        port = 23
    return host, port


def probe_connection(record: dict[str, Any], timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    host, port = _endpoint(record)
    secrets = secrets_from_record(record)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 5))
            try:
                banner = sock.recv(512)
            except TimeoutError:
                banner = b""
    except OSError as exc:
        message = redact_text(f"{type(exc).__name__}: {exc}", secrets)
        record_event(
            "telnet",
            "test",
            ok=False,
            credential_name=record.get("name"),
            host=host,
            username=record.get("username"),
            error=message,
        )
        raise ProtocolError(message) from None
    preview = redact_text(banner.decode("utf-8", errors="replace"), secrets).strip()
    if len(preview) > 200:
        preview = preview[:200] + "…"
    payload = {
        "ok": True,
        "protocol": "telnet",
        "host": host,
        "port": port,
        "username": record.get("username"),
        "credential_name": record.get("name"),
        "banner": preview,
        "error": None,
    }
    record_event(
        "telnet",
        "test",
        ok=True,
        credential_name=payload["credential_name"],
        host=host,
        username=payload["username"],
        port=port,
    )
    return payload


def send_line(record: dict[str, Any], command: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    host, port = _endpoint(record)
    secrets = secrets_from_record(record)
    command = command or ""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.recv(1024)
            except TimeoutError:
                pass
            sock.sendall((command + "\r\n").encode("utf-8", "replace"))
            chunks: list[bytes] = []
            total = 0
            while total < MAX_OUTPUT_BYTES:
                try:
                    piece = sock.recv(4096)
                except TimeoutError:
                    break
                if not piece:
                    break
                chunks.append(piece)
                total += len(piece)
    except OSError as exc:
        message = redact_text(f"{type(exc).__name__}: {exc}", secrets)
        raise ProtocolError(message) from None
    raw = b"".join(chunks)[:MAX_OUTPUT_BYTES]
    stdout = redact_text(raw.decode("utf-8", errors="replace"), secrets)
    payload = {
        "ok": True,
        "protocol": "telnet",
        "host": host,
        "port": port,
        "username": record.get("username"),
        "credential_name": record.get("name"),
        "command": command,
        "exit_status": 0,
        "stdout": stdout,
        "stderr": "",
        "truncated": len(raw) >= MAX_OUTPUT_BYTES,
    }
    record_event(
        "telnet",
        "run_command",
        ok=True,
        credential_name=payload["credential_name"],
        host=host,
        username=payload["username"],
        command=command,
    )
    return payload


class TelnetPlugin(ProtocolPlugin):
    id = "telnet"
    title = "Telnet"
    description = "Connect over Telnet (test banner, send a command). Same load path as SSH."
    default_enabled = True
    default_port = 23

    def register_mcp_tools(self, mcp: Any) -> None:
        from mcp_types import ToolAnnotations

        from remote_connections.libs.plugin.host import gated_record, raise_tool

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
