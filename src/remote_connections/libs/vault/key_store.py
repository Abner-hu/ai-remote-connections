"""Master-key backends. Key material is never logged or returned by MCP tools."""

from __future__ import annotations

import base64
import json
import logging
import os
from typing import Protocol

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from remote_connections.libs.core.paths import dpapi_key_path, vault_meta_path

log = logging.getLogger("remote_connections")

KEYRING_SERVICE = "remote-connections"
KEYRING_USER = "vault-key"


class KeyStore(Protocol):
    backend_name: str

    def get_or_create_key(self) -> bytes:
        """Return a Fernet key (url-safe base64, 32 bytes decoded)."""


class MemoryKeyStore:
    """In-memory store for tests. Not used in production."""

    backend_name = "memory"

    def __init__(self, key: bytes | None = None) -> None:
        self._key = key or Fernet.generate_key()

    def get_or_create_key(self) -> bytes:
        return self._key


class PassphraseKeyStore:
    backend_name = "passphrase"

    def __init__(self, passphrase: str) -> None:
        if not passphrase:
            raise ValueError("Passphrase is empty.")
        self._passphrase = passphrase

    def get_or_create_key(self) -> bytes:
        meta_path = vault_meta_path()
        salt: bytes | None = None
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                encoded = meta.get("kdf_salt")
                if encoded:
                    salt = base64.b64decode(encoded)
            except (OSError, json.JSONDecodeError, ValueError):
                salt = None
        if salt is None:
            salt = os.urandom(16)
            _merge_meta({"kdf": "scrypt", "kdf_salt": base64.b64encode(salt).decode("ascii")})
        kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
        raw = kdf.derive(self._passphrase.encode("utf-8"))
        return base64.urlsafe_b64encode(raw)


class KeyringKeyStore:
    backend_name = "keyring"

    def get_or_create_key(self) -> bytes:
        import keyring

        stored = keyring.get_password(KEYRING_SERVICE, KEYRING_USER)
        if stored:
            return stored.encode("ascii")
        key = Fernet.generate_key()
        keyring.set_password(KEYRING_SERVICE, KEYRING_USER, key.decode("ascii"))
        _merge_meta({"key_backend": "keyring"})
        return key


class DpapiKeyStore:
    backend_name = "dpapi"

    def get_or_create_key(self) -> bytes:
        import win32crypt

        path = dpapi_key_path()
        if path.exists():
            blob = path.read_bytes()
            _desc, data = win32crypt.CryptUnprotectData(blob, None, None, None, 0)
            return data
        key = Fernet.generate_key()
        blob = win32crypt.CryptProtectData(key, "remote-connections-vault", None, None, None, 0)
        path.write_bytes(blob)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        _merge_meta({"key_backend": "dpapi"})
        return key


class CompositeKeyStore:
    """Passphrase env, then OS keyring, then Windows DPAPI."""

    def __init__(self) -> None:
        self.backend_name = "uninitialized"
        self._inner: KeyStore | None = None

    def get_or_create_key(self) -> bytes:
        if self._inner is None:
            self._inner = _select_backend()
            self.backend_name = self._inner.backend_name
        return self._inner.get_or_create_key()


_default_store: KeyStore | None = None


def default_key_store() -> KeyStore:
    global _default_store
    if _default_store is None:
        override = os.environ.get("LINUX_MCP_KEY_STORE", "").strip().lower()
        if override == "memory":
            _default_store = MemoryKeyStore()
        else:
            _default_store = CompositeKeyStore()
    return _default_store


def reset_key_store_cache() -> None:
    """Test helper. Does not print or return key material."""
    global _default_store
    _default_store = None


def _select_backend() -> KeyStore:
    passphrase = os.environ.get("LINUX_MCP_VAULT_PASSPHRASE", "")
    if passphrase:
        log.info("Using passphrase-derived vault key from user environment.")
        return PassphraseKeyStore(passphrase)

    try:
        store = KeyringKeyStore()
        store.get_or_create_key()
        log.info("Using OS keyring for the vault master key.")
        return store
    except Exception as exc:  # noqa: BLE001 — fall back; do not include key material
        log.info("OS keyring unavailable (%s); trying DPAPI.", type(exc).__name__)

    if os.name == "nt":
        try:
            store = DpapiKeyStore()
            store.get_or_create_key()
            log.info("Using Windows DPAPI for the vault master key.")
            return store
        except Exception as exc:  # noqa: BLE001
            log.info("DPAPI unavailable (%s).", type(exc).__name__)

    raise RuntimeError(
        "Could not initialize a vault key backend. Set LINUX_MCP_VAULT_PASSPHRASE "
        "in your user environment (not in MCP client config), or fix OS keyring access."
    )


def _merge_meta(update: dict) -> None:
    path = vault_meta_path()
    meta: dict = {}
    if path.exists():
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}
    meta.update(update)
    path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
