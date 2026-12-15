"""Helpers so secret values never appear in tool results or logs."""

from __future__ import annotations

import re
from typing import Any, Mapping

SECRET_FIELD_NAMES = frozenset(
    {
        "password",
        "passphrase",
        "private_key",
        "private_key_path",
        "secret",
        "token",
        "master_key",
        "vault_key",
        "verification_code",
        "otp",
        "otp_code",
        "otp_secret",
        "totp",
        "totp_secret",
        "provisioning_uri",
        "otpauth",
    }
)

_PRIVATE_KEY_MARKERS = (
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "BEGIN PRIVATE KEY",
)


def looks_like_private_key(text: str) -> bool:
    upper = text.upper()
    return any(marker in upper for marker in _PRIVATE_KEY_MARKERS)


def public_credential(record: Mapping[str, Any]) -> dict[str, Any]:
    """Return metadata only. Secret fields are omitted, never masked-in-place copies of values."""
    from remote_connections.libs.core.endpoint import display_url, notes_text

    return {
        "name": record.get("name"),
        "host": record.get("host"),
        "port": record.get("port"),
        "username": record.get("username"),
        "url": display_url(dict(record)),
        "notes": notes_text(dict(record)),
        "auth_type": record.get("auth_type"),
        "created_at": record.get("created_at"),
        "updated_at": record.get("updated_at"),
        "has_password": bool(record.get("password")),
        "has_private_key": bool(record.get("private_key")),
        "has_passphrase": bool(record.get("passphrase")),
    }


def redact_text(text: str, secrets: list[str] | tuple[str, ...] = ()) -> str:
    """Replace known secret strings. Short values are skipped to avoid mangling normal output."""
    redacted = text
    for secret in secrets:
        if not secret or len(secret) < 8:
            continue
        redacted = redacted.replace(secret, "***")
    return redacted


def secrets_from_record(record: Mapping[str, Any] | None) -> list[str]:
    if not record:
        return []
    out: list[str] = []
    for key in ("password", "passphrase", "private_key"):
        value = record.get(key)
        if isinstance(value, str) and value:
            out.append(value)
    return out


def sanitize_error(exc: BaseException, secrets: list[str] | None = None) -> str:
    message = f"{type(exc).__name__}: {exc}"
    return redact_text(message, secrets or [])


_SECRET_LINE = re.compile(r"(?i)(password|passphrase|private[_ ]key|secret|token)\s*[:=]\s*\S+")


def strip_secret_assignments(text: str) -> str:
    return _SECRET_LINE.sub(r"\1=***", text)
