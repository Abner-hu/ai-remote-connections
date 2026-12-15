from __future__ import annotations

from remote_connections.libs.core.audit import record_event, _rotate_if_needed
from remote_connections.libs.core.paths import ops_log_path
from remote_connections.libs.vault.store import Vault


SECRET = "audit-secret-password-xyz"


def test_vault_add_logs_metadata_not_secret(isolated_vault):
    Vault().add(name="lan65", host="192.168.65.100", username="debian", password=SECRET)
    text = ops_log_path().read_text(encoding="utf-8")
    assert SECRET not in text
    assert '"action": "add"' in text
    assert "lan65" in text
    assert "debian" in text
    assert "192.168.65.100" in text


def test_record_event_redacts_totp(isolated_vault):
    record_event("totp", "accepted", totp="123456", totp_secret="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    text = ops_log_path().read_text(encoding="utf-8")
    assert "123456" not in text
    assert "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" not in text
    assert "has_totp" in text
    assert "has_totp_secret" in text
    assert '"totp":' not in text
    assert '"totp_secret"' not in text


def test_record_event_redacts_password_fields(isolated_vault):
    record_event("ssh", "run_command", command="whoami", stdout="debian", password=SECRET)
    text = ops_log_path().read_text(encoding="utf-8")
    assert SECRET not in text
    assert "whoami" in text
    assert "has_password" in text


def test_rotate_caps_size(isolated_vault, monkeypatch):
    path = ops_log_path()
    path.write_text("x" * 200, encoding="utf-8")
    _rotate_if_needed(path, max_bytes=100, backups=2)
    assert not path.exists()
    assert path.with_name("ops.log.1").exists()
