from __future__ import annotations

import json

import pytest

from remote_connections.libs.core.paths import ops_log_path
from remote_connections.libs.auth.totp import (
    InvalidTotp,
    begin_enroll,
    confirm_enroll,
    current_code,
    gate_totp,
    is_enrolled,
    provisioning_uri,
    qr_matrix,
    verify_totp,
)

# RFC 6238 Appendix B SHA-1 test secret (ASCII 12345678901234567890 as base32).
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_rfc6238_sha1_vectors():
    assert current_code(secret=RFC_SECRET, at=59) == "287082"
    assert current_code(secret=RFC_SECRET, at=1111111109) == "081804"
    assert current_code(secret=RFC_SECRET, at=1111111111) == "050471"
    assert current_code(secret=RFC_SECRET, at=1234567890) == "005924"


def test_verify_accepts_adjacent_window():
    at = 1_111_111_111
    code = current_code(secret=RFC_SECRET, at=at)
    assert verify_totp(code, secret=RFC_SECRET, at=at)
    assert verify_totp(code, secret=RFC_SECRET, at=at + 29)
    assert not verify_totp("000000", secret=RFC_SECRET, at=at)
    assert not verify_totp(None, secret=RFC_SECRET, at=at)


def test_provisioning_uri_is_google_authenticator():
    uri = provisioning_uri(RFC_SECRET)
    assert uri.startswith("otpauth://totp/")
    assert "AI%20Remote%20Connections" in uri
    assert "secret=" + RFC_SECRET in uri
    assert "period=30" in uri
    assert "digits=6" in uri
    assert "algorithm=SHA1" in uri


def test_enroll_qr_matrix_is_scannable_square(isolated_vault):
    pending = begin_enroll()
    matrix = qr_matrix(pending["uri"])
    assert pending["uri"].startswith("otpauth://totp/")
    assert len(matrix) >= 21
    assert all(len(row) == len(matrix) for row in matrix)
    assert any(cell for row in matrix for cell in row)
    if ops_log_path().exists():
        text = ops_log_path().read_text(encoding="utf-8")
        assert pending["uri"] not in text
        assert pending["secret"] not in text


def test_enroll_requires_valid_code_then_persists(isolated_vault):
    assert is_enrolled() is False
    pending = begin_enroll()
    assert pending["secret"]
    assert pending["uri"].startswith("otpauth://totp/")
    assert not is_enrolled()
    with pytest.raises(InvalidTotp):
        confirm_enroll(pending["secret"], "000000")
    assert not is_enrolled()
    code = current_code(secret=pending["secret"])
    confirm_enroll(pending["secret"], code)
    assert is_enrolled()
    assert verify_totp(current_code())


def test_gate_not_enrolled_prompts():
    prompt = gate_totp(None, credential_name="titan")
    assert prompt is not None
    assert prompt["needs_totp"] is True
    assert prompt["reason"] == "not_enrolled"
    assert "Google Authenticator" in prompt["prompt"]


def test_gate_missing_and_invalid_and_valid(isolated_vault, monkeypatch):
    monkeypatch.setenv("LINUX_MCP_TOTP_SECRET", RFC_SECRET)
    from remote_connections.libs.auth.totp import reset_totp_cache

    reset_totp_cache()
    prompt = gate_totp(None, credential_name="titan")
    assert prompt is not None
    assert prompt["reason"] == "missing"
    with pytest.raises(InvalidTotp, match="invalid or expired"):
        gate_totp("000000", credential_name="titan")
    assert gate_totp(current_code(), credential_name="titan") is None


def test_totp_not_written_to_ops_log(isolated_vault, monkeypatch):
    monkeypatch.setenv("LINUX_MCP_TOTP_SECRET", RFC_SECRET)
    from remote_connections.libs.auth.totp import reset_totp_cache

    reset_totp_cache()
    code = current_code()
    gate_totp(code, credential_name="titan")
    text = ops_log_path().read_text(encoding="utf-8")
    assert code not in text
    assert RFC_SECRET not in text
    payload = json.loads(text.strip().splitlines()[-1])
    assert payload["action"] == "accepted"
    assert "totp" not in payload


def test_enroll_does_not_log_secret(isolated_vault):
    pending = begin_enroll()
    confirm_enroll(pending["secret"], current_code(secret=pending["secret"]))
    text = ops_log_path().read_text(encoding="utf-8")
    assert pending["secret"] not in text
    assert pending["uri"] not in text
    assert "otpauth://" not in text
