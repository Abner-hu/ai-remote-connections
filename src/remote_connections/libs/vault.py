"""Encrypted named-credential vault. Secret values never appear in list/status output."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from remote_connections.libs.audit import record_event
from remote_connections.libs.endpoint import resolve_endpoint
from remote_connections.libs.key_store import KeyStore, default_key_store
from remote_connections.libs.paths import vault_meta_path, vault_path
from remote_connections.libs.redact import public_credential

log = logging.getLogger("remote_connections")

NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
VAULT_VERSION = 1


class VaultError(Exception):
    """User-facing vault error. Messages must not contain secret values."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Vault:
    def __init__(self, data_file: Path | None = None, key_store: KeyStore | None = None) -> None:
        self._path = data_file or vault_path()
        self._key_store = key_store or default_key_store()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def backend_name(self) -> str:
        return getattr(self._key_store, "backend_name", "unknown")

    def status(self) -> dict[str, Any]:
        self._key_store.get_or_create_key()
        records = self._load()
        return {
            "vault_path": str(self._path),
            "key_backend": self.backend_name,
            "encrypted_at_rest": True,
            "cipher": "fernet",
            "credential_count": len(records),
            "names": sorted(records),
            "exists": self._path.exists(),
        }

    def list_credentials(self) -> list[dict[str, Any]]:
        records = self._load()
        return [public_credential(records[name]) for name in sorted(records)]

    def get_public(self, name: str) -> dict[str, Any]:
        record = self._require(name)
        return public_credential(record)

    def get_record(self, name: str) -> dict[str, Any]:
        """Internal use for SSH. Callers must not print the return value."""
        return dict(self._require(name))

    def add(
        self,
        *,
        name: str,
        host: str | None = None,
        username: str,
        port: int | None = None,
        url: str | None = None,
        notes: str | None = None,
        password: str | None = None,
        private_key: str | None = None,
        private_key_path: str | None = None,
        passphrase: str | None = None,
    ) -> dict[str, Any]:
        name = _validate_name(name)
        records = self._load()
        if name in records:
            raise VaultError(f"Credential {name!r} already exists. Use credentials_update.")
        record = self._build_record(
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
            created_at=_utc_now(),
        )
        records[name] = record
        self._save(records)
        public = public_credential(record)
        log.info(
            "Added credential %s for %s@%s:%s",
            name,
            record["username"],
            record["host"],
            record["port"],
        )
        record_event("vault", "add", **public)
        return public

    def update(
        self,
        *,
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
        name = _validate_name(name)
        records = self._load()
        record = dict(self._require(name, records))
        if host is not None or url is not None or port is not None:
            resolved_host, resolved_port, resolved_url, _scheme = resolve_endpoint(
                host=host if host is not None else record.get("host"),
                port=port if port is not None else record.get("port"),
                url=url if url is not None else record.get("url"),
            )
            if resolved_host:
                record["host"] = _validate_host(resolved_host)
            record["port"] = _validate_port(resolved_port)
            record["url"] = resolved_url
        if username is not None:
            record["username"] = _validate_username(username)
        if notes is not None:
            record["notes"] = str(notes)
        if clear_password:
            record["password"] = None
        elif password is not None:
            record["password"] = password
        if clear_private_key:
            record["private_key"] = None
        elif private_key_path:
            record["private_key"] = _read_local_key_file(private_key_path)
        elif private_key is not None:
            record["private_key"] = private_key
        if clear_passphrase:
            record["passphrase"] = None
        elif passphrase is not None:
            record["passphrase"] = passphrase
        _validate_auth(record["password"], record["private_key"])
        record["auth_type"] = "key" if record["private_key"] else "password"
        record["updated_at"] = _utc_now()
        records[name] = record
        self._save(records)
        public = public_credential(record)
        log.info("Updated credential %s", name)
        record_event("vault", "update", **public)
        return public

    def delete(self, name: str) -> dict[str, Any]:
        name = _validate_name(name)
        records = self._load()
        if name not in records:
            raise VaultError(f"Credential {name!r} not found.")
        del records[name]
        self._save(records)
        log.info("Deleted credential %s", name)
        record_event("vault", "delete", name=name)
        return {"deleted": name}

    def _require(self, name: str, records: dict[str, Any] | None = None) -> dict[str, Any]:
        name = _validate_name(name)
        records = records if records is not None else self._load()
        if name not in records:
            raise VaultError(f"Credential {name!r} not found.")
        return records[name]

    def _build_record(
        self,
        *,
        name: str,
        host: str | None,
        username: str,
        port: int | None,
        url: str | None,
        notes: str | None,
        password: str | None,
        private_key: str | None,
        private_key_path: str | None,
        passphrase: str | None,
        created_at: str,
    ) -> dict[str, Any]:
        key_material = private_key
        if private_key_path:
            if key_material:
                raise VaultError("Pass either private_key or private_key_path, not both.")
            key_material = _read_local_key_file(private_key_path)
        _validate_auth(password, key_material)
        resolved_host, resolved_port, resolved_url, _scheme = resolve_endpoint(
            host=host, port=port, url=url
        )
        if not resolved_host:
            raise VaultError("Host or URL is required.")
        return {
            "name": name,
            "host": _validate_host(resolved_host),
            "port": _validate_port(resolved_port),
            "username": _validate_username(username),
            "url": resolved_url,
            "notes": notes or "",
            "auth_type": "key" if key_material else "password",
            "password": password or None,
            "private_key": key_material,
            "passphrase": passphrase or None,
            "created_at": created_at,
            "updated_at": created_at,
        }

    def _fernet(self) -> Fernet:
        return Fernet(self._key_store.get_or_create_key())

    def _load(self) -> dict[str, Any]:
        if not self._path.exists():
            return {}
        try:
            token = self._path.read_bytes()
            payload = self._fernet().decrypt(token)
            data = json.loads(payload.decode("utf-8"))
        except InvalidToken as exc:
            raise VaultError(
                "Vault could not be decrypted. Check LINUX_MCP_VAULT_PASSPHRASE or the OS keyring entry."
            ) from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise VaultError("Vault file is unreadable.") from exc
        creds = data.get("credentials", {})
        if not isinstance(creds, dict):
            raise VaultError("Vault file is unreadable.")
        return creds

    def _save(self, records: dict[str, Any]) -> None:
        payload = json.dumps({"version": VAULT_VERSION, "credentials": records}, indent=2).encode("utf-8")
        token = self._fernet().encrypt(payload)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".vault.tmp")
        tmp.write_bytes(token)
        tmp.replace(self._path)
        try:
            self._path.chmod(0o600)
        except OSError:
            pass
        meta_path = vault_meta_path()
        meta = {}
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                meta = {}
        meta["version"] = VAULT_VERSION
        meta["key_backend"] = self.backend_name
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


def _validate_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME_RE.fullmatch(name):
        raise VaultError("Credential name must be 1–64 characters: letters, digits, dot, underscore, hyphen.")
    return name


def _validate_host(host: str) -> str:
    host = (host or "").strip()
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        raise VaultError("Host is required and must be a hostname or IP without spaces.")
    return host


def _validate_username(username: str) -> str:
    username = (username or "").strip()
    if not username or len(username) > 64 or any(ch.isspace() for ch in username):
        raise VaultError("Username is required.")
    return username


def _validate_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise VaultError("Port must be an integer between 1 and 65535.")
    return port


def _validate_auth(password: str | None, private_key: str | None) -> None:
    if not password and not private_key:
        raise VaultError("Provide a password or a private key (inline or via private_key_path).")


def _read_local_key_file(path_str: str) -> str:
    path = Path(path_str).expanduser()
    if not path.is_file():
        raise VaultError("private_key_path does not exist or is not a file.")
    try:
        data = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VaultError("Could not read private_key_path.") from exc
    if not data.strip():
        raise VaultError("private_key_path is empty.")
    return data
