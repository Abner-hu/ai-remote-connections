"""Google Authenticator TOTP (RFC 6238). The secret and codes are never logged."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from typing import Any
from urllib.parse import quote

from remote_connections.libs.core.audit import record_event
from remote_connections import PRODUCT_NAME
from remote_connections.libs.core.paths import totp_secret_path

PERIOD_SECONDS = 30
CODE_DIGITS = 6
VALID_WINDOWS = 1
ISSUER = PRODUCT_NAME
ACCOUNT = "vault"
KEYRING_SERVICE = "remote-connections"
KEYRING_USER = "totp-secret"

PROMPT_MISSING = (
    "This action uses a stored credential and needs the current 6-digit TOTP from "
    "Google Authenticator. Ask the user for the code and retry with totp set to that value."
)
PROMPT_NOT_ENROLLED = (
    "TOTP is not enrolled. Open the Qt credential window on this laptop, scan the QR "
    "code with Google Authenticator, confirm with one code, then retry this tool with totp."
)

_secret: str | None = None
_secret_loaded = False


class InvalidTotp(Exception):
    """Wrong or expired TOTP. Message must not include the expected value."""


class TotpError(Exception):
    """Enrollment or storage error. Must not include the secret."""


def now() -> float:
    return time.time()


def reset_totp_cache() -> None:
    global _secret, _secret_loaded
    _secret = None
    _secret_loaded = False


def is_enrolled() -> bool:
    return get_secret() is not None


def begin_enroll() -> dict[str, str]:
    """Return a pending secret and otpauth URI. Caller must not log either value."""
    secret = _new_secret()
    return {
        "secret": secret,
        "uri": provisioning_uri(secret),
        "issuer": ISSUER,
        "account": ACCOUNT,
    }


def confirm_enroll(secret: str, code: str, *, at: float | None = None) -> None:
    if not verify_totp(code, secret=secret, at=at):
        raise InvalidTotp(
            "TOTP is invalid or expired. Scan the QR with Google Authenticator and try the current code."
        )
    _persist_secret(secret)
    reset_totp_cache()
    record_event("totp", "enrolled")


def verify_totp(code: str | None, *, secret: str | None = None, at: float | None = None) -> bool:
    offered = (code or "").strip().replace(" ", "")
    if len(offered) != CODE_DIGITS or not offered.isdigit():
        return False
    key = secret if secret is not None else get_secret()
    if not key:
        return False
    stamp = at if at is not None else now()
    counter = int(stamp // PERIOD_SECONDS)
    for offset in range(-VALID_WINDOWS, VALID_WINDOWS + 1):
        if hmac.compare_digest(offered, _code_for_counter(key, counter + offset)):
            return True
    return False


def current_code(*, secret: str | None = None, at: float | None = None) -> str:
    """For tests and enrollment confirmation. Do not show this in the GUI or logs."""
    key = secret if secret is not None else get_secret()
    if not key:
        raise TotpError("TOTP is not enrolled.")
    stamp = at if at is not None else now()
    return _code_for_counter(key, int(stamp // PERIOD_SECONDS))


def provisioning_uri(secret: str) -> str:
    label = quote(f"{ISSUER}:{ACCOUNT}")
    issuer = quote(ISSUER)
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={issuer}"
        f"&algorithm=SHA1&digits={CODE_DIGITS}&period={PERIOD_SECONDS}"
    )


def qr_matrix(data: str) -> list[list[bool]]:
    """QR bitmap for Google Authenticator to scan (otpauth URI). Never logs the payload."""
    try:
        import qrcode
    except ImportError as exc:
        raise TotpError(
            "The qrcode package is required to show a TOTP QR code. Install with: pip install qrcode"
        ) from exc
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=1,
        border=4,
    )
    qr.add_data(data)
    qr.make(fit=True)
    matrix = [[bool(cell) for cell in row] for row in qr.get_matrix()]
    if not matrix or len(matrix) < 21 or len(matrix) != len(matrix[0]):
        raise TotpError("Could not generate a TOTP QR code.")
    return matrix


def gate_totp(totp: str | None, *, credential_name: str | None = None) -> dict[str, Any] | None:
    """Return a prompt dict if the AI must collect a TOTP; None if the call may proceed."""
    if not is_enrolled():
        record_event("totp", "required", reason="not_enrolled", credential_name=credential_name)
        return {
            "ok": False,
            "needs_totp": True,
            "reason": "not_enrolled",
            "prompt": PROMPT_NOT_ENROLLED,
        }
    offered = (totp or "").strip()
    if not offered:
        record_event("totp", "required", reason="missing", credential_name=credential_name)
        return {
            "ok": False,
            "needs_totp": True,
            "reason": "missing",
            "prompt": PROMPT_MISSING,
        }
    if not verify_totp(offered):
        record_event("totp", "rejected", reason="invalid", credential_name=credential_name)
        raise InvalidTotp(
            "TOTP is invalid or expired. Ask the user for the current Google Authenticator code."
        )
    record_event("totp", "accepted", credential_name=credential_name)
    return None


def get_secret() -> str | None:
    global _secret, _secret_loaded
    if _secret_loaded:
        return _secret
    env = os.environ.get("LINUX_MCP_TOTP_SECRET", "").strip().replace(" ", "").upper()
    if env:
        _secret = env
        _secret_loaded = True
        return _secret
    _secret = _load_secret()
    _secret_loaded = True
    return _secret


def _new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _decode_secret(secret: str) -> bytes:
    padded = secret.strip().replace(" ", "").upper()
    pad = (-len(padded)) % 8
    return base64.b32decode(padded + ("=" * pad), casefold=True)


def _code_for_counter(secret: str, counter: int) -> str:
    digest = hmac.new(_decode_secret(secret), struct.pack(">Q", int(counter)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return f"{number % (10 ** CODE_DIGITS):0{CODE_DIGITS}d}"


def _use_keyring() -> bool:
    return os.environ.get("LINUX_MCP_KEY_STORE", "").strip().lower() != "memory"


def _load_secret() -> str | None:
    if _use_keyring():
        try:
            import keyring

            stored = keyring.get_password(KEYRING_SERVICE, KEYRING_USER)
            if stored:
                return stored.strip().replace(" ", "").upper()
        except Exception:
            pass
    path = totp_secret_path()
    if path.exists():
        try:
            return path.read_text(encoding="ascii").strip().replace(" ", "").upper()
        except OSError:
            return None
    return None


def _persist_secret(secret: str) -> None:
    normalized = secret.strip().replace(" ", "").upper()
    if _use_keyring():
        try:
            import keyring

            keyring.set_password(KEYRING_SERVICE, KEYRING_USER, normalized)
            return
        except Exception:
            pass
    path = totp_secret_path()
    path.write_text(normalized, encoding="ascii")
    try:
        path.chmod(0o600)
    except OSError:
        pass
