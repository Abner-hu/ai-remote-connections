"""Add/update vault credentials without importing Qt. Secrets are never logged."""

from __future__ import annotations

import logging
from typing import Any

from remote_connections.libs.core.endpoint import display_url, notes_text, resolve_endpoint
from remote_connections.libs.vault.store import Vault, VaultError

log = logging.getLogger("remote_connections.libs.vault.credentials")

SECRET_MASK = "••••••••"

PASSWORD_TABLE_HEADERS = ("用户名", "密码", "网址", "备注")
KEY_TABLE_HEADERS = ("用户名", "密钥", "网址", "备注")


def masked_secret(present: bool) -> str:
    """Mask indicator only. Never pass the secret value in."""
    return SECRET_MASK if present else ""


def save_credential(
    *,
    name: str,
    username: str,
    host: str | None = None,
    port: int | None = None,
    url: str | None = None,
    notes: str | None = None,
    password: str | None = None,
    key_path: str | None = None,
    private_key: str | None = None,
    passphrase: str | None = None,
    vault: Vault | None = None,
) -> dict[str, Any]:
    """Add or update a named credential. Empty secret fields are left unchanged on update."""
    vault = vault or Vault()
    name = (name or "").strip()
    username = (username or "").strip()
    notes = notes if notes is None else str(notes)
    password = password or None
    key_path = (key_path or "").strip() or None
    private_key = private_key or None
    passphrase = passphrase or None
    host, port, url, _scheme = resolve_endpoint(host=host, port=port, url=url)
    if not host:
        raise VaultError("网址 or host is required.")
    existing = {item["name"] for item in vault.list_credentials()}
    if name in existing:
        public = vault.update(
            name=name,
            host=host,
            username=username or None,
            port=port,
            url=url,
            notes=notes,
            password=password,
            private_key=private_key,
            private_key_path=key_path,
            passphrase=passphrase,
        )
        log.info("Updated credential %s", name)
        return public
    public = vault.add(
        name=name,
        host=host,
        username=username,
        port=port,
        url=url,
        notes=notes or "",
        password=password,
        private_key=private_key,
        private_key_path=key_path,
        passphrase=passphrase,
    )
    log.info("Added credential %s", name)
    return public


def _display_row(item: dict[str, Any], *, secret_present: bool) -> dict[str, Any]:
    return {
        "name": item.get("name"),
        "username": item.get("username") or "",
        "secret_mask": masked_secret(secret_present),
        "url": display_url(item),
        "notes": notes_text(item),
    }


def password_table_rows(vault: Vault | None = None) -> list[dict[str, Any]]:
    """Password tab rows. Secret values are never included; password column is a mask."""
    vault = vault or Vault()
    rows = []
    for item in vault.list_credentials():
        if item.get("has_private_key"):
            continue
        rows.append(_display_row(item, secret_present=bool(item.get("has_password"))))
    return rows


def key_table_rows(vault: Vault | None = None) -> list[dict[str, Any]]:
    """Key tab rows. Key material is never included; key column is a mask."""
    vault = vault or Vault()
    rows = []
    for item in vault.list_credentials():
        if not item.get("has_private_key"):
            continue
        rows.append(_display_row(item, secret_present=True))
    return rows


def table_rows(vault: Vault | None = None) -> list[dict[str, Any]]:
    """All credentials as metadata. Secret values are never included."""
    vault = vault or Vault()
    return [
        {
            "name": item.get("name"),
            "host": item.get("host"),
            "port": item.get("port"),
            "username": item.get("username"),
            "url": display_url(item),
            "notes": notes_text(item),
            "auth_type": item.get("auth_type"),
            "has_password": item.get("has_password"),
            "has_private_key": item.get("has_private_key"),
            "has_passphrase": item.get("has_passphrase"),
        }
        for item in vault.list_credentials()
    ]


def public_summary(public: dict[str, Any]) -> str:
    auth = public.get("auth_type") or "unknown"
    target = public.get("url") or f"{public.get('username')}@{public.get('host')}:{public.get('port')}"
    return f"Saved {public.get('name')!r} → {target} ({auth}); secrets encrypted at rest"
