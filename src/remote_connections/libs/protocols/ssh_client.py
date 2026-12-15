"""SSH client for Linux hosts using vault credentials. Never logs secrets."""

from __future__ import annotations

import logging
import posixpath
from io import StringIO
from typing import Any

import paramiko
from paramiko.ssh_exception import SSHException

from remote_connections.libs.core.audit import record_event
from remote_connections.libs.core.paths import known_hosts_path
from remote_connections.libs.core.redact import looks_like_private_key, redact_text, secrets_from_record
from remote_connections.libs.plugin.base import ProtocolError

log = logging.getLogger("remote_connections")

DEFAULT_TIMEOUT = 20
MAX_OUTPUT_BYTES = 32_768
MAX_FILE_BYTES = 131_072

BLOCKED_EXACT = frozenset(
    {
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/shadow-",
        "/etc/gshadow-",
        "/etc/sudoers",
        "/etc/sudoers.d",
    }
)
BLOCKED_BASENAMES = frozenset(
    {
        "shadow",
        "gshadow",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "identity",
    }
)
ALLOWED_SSH_BASENAMES = frozenset({"authorized_keys", "known_hosts", "config", "config.d"})


class SshError(ProtocolError):
    """User-facing SSH error. Messages must not contain secret values."""


class RecordingHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self) -> None:
        self.fingerprint: str | None = None
        self.unknown = False
        self.key_type: str | None = None

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        self.unknown = True
        self.fingerprint = key.fingerprint
        self.key_type = key.get_name()
        client.get_host_keys().add(hostname, key.get_name(), key)
        path = known_hosts_path()
        try:
            client.get_host_keys().save(str(path))
        except OSError:
            log.info("Could not persist known_hosts; fingerprint still verified in-session.")


def connect(record: dict[str, Any], timeout: int = DEFAULT_TIMEOUT) -> tuple[paramiko.SSHClient, dict[str, Any]]:
    client = paramiko.SSHClient()
    host_keys_file = known_hosts_path()
    if host_keys_file.exists():
        try:
            client.load_host_keys(str(host_keys_file))
        except OSError:
            log.info("Could not load known_hosts; a new fingerprint will be recorded.")
    policy = RecordingHostKeyPolicy()
    client.set_missing_host_key_policy(policy)

    secrets = secrets_from_record(record)
    kwargs: dict[str, Any] = {
        "hostname": record["host"],
        "port": int(record["port"]),
        "username": record["username"],
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
        "allow_agent": False,
        "look_for_keys": False,
    }
    try:
        if record.get("private_key"):
            pkey = paramiko.PKey.from_private_key(
                StringIO(record["private_key"]),
                password=record.get("passphrase") or None,
            )
            kwargs["pkey"] = pkey
        else:
            kwargs["password"] = record.get("password")
        client.connect(**kwargs)
    except SSHException as exc:
        client.close()
        raise SshError(redact_text(f"SSH error: {exc}", secrets)) from None
    except Exception as exc:  # noqa: BLE001 — normalize for MCP
        client.close()
        raise SshError(redact_text(f"{type(exc).__name__}: {exc}", secrets)) from None

    host_key = client.get_transport().get_remote_server_key() if client.get_transport() else None
    meta = {
        "host": record["host"],
        "port": record["port"],
        "username": record["username"],
        "credential_name": record.get("name"),
        "auth_type": record.get("auth_type"),
        "host_key_fingerprint": host_key.fingerprint if host_key else policy.fingerprint,
        "host_key_type": host_key.get_name() if host_key else policy.key_type,
        "new_host_key": policy.unknown,
    }
    return client, meta


def run_command(record: dict[str, Any], command: str, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    command = (command or "").strip()
    if not command:
        raise SshError("Command is required.")
    if "\x00" in command:
        raise SshError("Command contains a null byte.")
    secrets = secrets_from_record(record)
    try:
        client, meta = connect(record, timeout=timeout)
        try:
            stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            stdin.close()
            out = _read_capped(stdout, MAX_OUTPUT_BYTES)
            err = _read_capped(stderr, MAX_OUTPUT_BYTES)
            status = stdout.channel.recv_exit_status()
        finally:
            client.close()
    except SshError as exc:
        record_event(
            "ssh",
            "run_command",
            ok=False,
            credential_name=record.get("name"),
            host=record.get("host"),
            username=record.get("username"),
            command=command,
            error=str(exc),
        )
        raise
    except Exception as exc:  # noqa: BLE001
        message = redact_text(f"{type(exc).__name__}: {exc}", secrets)
        record_event(
            "ssh",
            "run_command",
            ok=False,
            credential_name=record.get("name"),
            host=record.get("host"),
            username=record.get("username"),
            command=command,
            error=message,
        )
        raise SshError(message) from None
    payload = {
        **meta,
        "command": command,
        "exit_status": status,
        "stdout": redact_text(out, secrets),
        "stderr": redact_text(err, secrets),
        "truncated": len(out.encode("utf-8", "replace")) >= MAX_OUTPUT_BYTES
        or len(err.encode("utf-8", "replace")) >= MAX_OUTPUT_BYTES,
    }
    record_event(
        "ssh",
        "run_command",
        ok=payload["exit_status"] == 0,
        credential_name=payload.get("credential_name"),
        host=payload.get("host"),
        username=payload.get("username"),
        command=command,
        exit_status=payload["exit_status"],
        stdout=payload["stdout"],
        stderr=payload["stderr"],
        truncated=payload["truncated"],
    )
    return payload


def test_connection(record: dict[str, Any]) -> dict[str, Any]:
    result = run_command(record, "uname -a && hostname && whoami")
    return {
        "ok": result["exit_status"] == 0,
        "host": result["host"],
        "port": result["port"],
        "username": result["username"],
        "credential_name": result["credential_name"],
        "auth_type": result["auth_type"],
        "host_key_fingerprint": result["host_key_fingerprint"],
        "host_key_type": result["host_key_type"],
        "new_host_key": result["new_host_key"],
        "uname": result["stdout"].strip(),
        "error": result["stderr"].strip() or None,
    }


def list_processes(record: dict[str, Any]) -> dict[str, Any]:
    return run_command(record, "ps aux --sort=-%cpu | head -n 40")


def list_services(record: dict[str, Any]) -> dict[str, Any]:
    return run_command(
        record,
        "if command -v systemctl >/dev/null 2>&1; then "
        "systemctl list-units --type=service --state=running --no-pager --no-legend; "
        "else service --status-all 2>&1 | head -n 80; fi",
    )


def disk_usage(record: dict[str, Any]) -> dict[str, Any]:
    return run_command(record, "df -hT")


def memory_usage(record: dict[str, Any]) -> dict[str, Any]:
    return run_command(
        record,
        "if command -v free >/dev/null 2>&1; then free -h; fi; echo '---'; cat /proc/meminfo | head -n 20",
    )


def read_file(record: dict[str, Any], remote_path: str) -> dict[str, Any]:
    remote_path = (remote_path or "").strip()
    _assert_safe_remote_path(remote_path)
    secrets = secrets_from_record(record)
    client, meta = connect(record)
    try:
        sftp = client.open_sftp()
        try:
            stat = sftp.stat(remote_path)
            size = int(getattr(stat, "st_size", 0) or 0)
            if size > MAX_FILE_BYTES:
                raise SshError(f"File is {size} bytes; limit is {MAX_FILE_BYTES} bytes.")
            with sftp.open(remote_path, "r") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        finally:
            sftp.close()
    except SshError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise SshError(redact_text(f"{type(exc).__name__}: {exc}", secrets)) from None
    finally:
        client.close()

    if isinstance(data, bytes):
        if b"\x00" in data:
            raise SshError("Refusing to return binary file contents.")
        text = data.decode("utf-8", errors="replace")
    else:
        text = str(data)
    if looks_like_private_key(text):
        raise SshError("Refusing to return content that looks like a private key.")
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise SshError(f"File exceeds the {MAX_FILE_BYTES} byte limit.")
    content = redact_text(text, secrets)
    payload = {
        **meta,
        "path": remote_path,
        "size_bytes": size,
        "content": content,
    }
    record_event(
        "ssh",
        "read_file",
        ok=True,
        credential_name=payload.get("credential_name"),
        host=payload.get("host"),
        username=payload.get("username"),
        path=remote_path,
        size_bytes=size,
        content=content,
    )
    return payload


def _read_capped(channel_file: Any, limit: int) -> str:
    raw = channel_file.read(limit)
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _assert_safe_remote_path(remote_path: str) -> None:
    if not remote_path or remote_path[0] != "/":
        raise SshError("Path must be an absolute POSIX path (start with /).")
    if "\x00" in remote_path:
        raise SshError("Path contains a null byte.")
    normalized = posixpath.normpath(remote_path)
    if normalized != remote_path and ".." in remote_path:
        raise SshError("Path must not contain .. segments.")
    if normalized in BLOCKED_EXACT or any(normalized == p or normalized.startswith(p + "/") for p in BLOCKED_EXACT):
        raise SshError("Refusing to read a sensitive system file.")
    basename = posixpath.basename(normalized)
    if basename in BLOCKED_BASENAMES and not basename.endswith(".pub"):
        raise SshError("Refusing to read a private-key or shadow-style filename.")
    parts = normalized.split("/")
    if ".ssh" in parts:
        if basename not in ALLOWED_SSH_BASENAMES and not basename.endswith(".pub"):
            raise SshError("Refusing to read private files under .ssh.")
