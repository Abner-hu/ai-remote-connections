from __future__ import annotations

import json

import pytest

from remote_connections.libs.vault.key_store import PassphraseKeyStore, reset_key_store_cache
from remote_connections.libs.core.redact import public_credential
from remote_connections.libs.vault.store import Vault, VaultError


SECRET = "super-secret-password-xyz"


def test_add_list_update_delete_never_exposes_secret(isolated_vault):
    vault = Vault()
    added = vault.add(name="prod-web", host="10.0.0.5", username="ubuntu", password=SECRET)
    assert added["name"] == "prod-web"
    assert added["host"] == "10.0.0.5"
    assert added["has_password"] is True
    assert SECRET not in json.dumps(added)
    assert "password" not in added

    listed = vault.list_credentials()
    assert [item["name"] for item in listed] == ["prod-web"]
    assert SECRET not in json.dumps(listed)

    status = vault.status()
    assert status["credential_count"] == 1
    assert status["encrypted_at_rest"] is True
    assert "prod-web" in status["names"]
    assert SECRET not in json.dumps(status)
    assert "key" not in json.dumps(status).lower() or status["key_backend"] == "memory"

    updated = vault.update(name="prod-web", host="10.0.0.8", password="another-secret-password")
    assert updated["host"] == "10.0.0.8"
    assert "another-secret-password" not in json.dumps(updated)

    deleted = vault.delete("prod-web")
    assert deleted == {"deleted": "prod-web"}
    assert vault.list_credentials() == []


def test_vault_file_is_not_plaintext(isolated_vault):
    vault = Vault()
    vault.add(name="db", host="db.internal", username="ops", password=SECRET)
    raw = (isolated_vault / "credentials.vault").read_bytes()
    assert SECRET.encode("utf-8") not in raw
    assert b"ops" not in raw
    assert b"db.internal" not in raw
    text_meta = (isolated_vault / "vault.meta.json").read_text(encoding="utf-8")
    assert SECRET not in text_meta


def test_duplicate_and_missing(isolated_vault):
    vault = Vault()
    vault.add(name="a", host="h", username="u", password=SECRET)
    with pytest.raises(VaultError, match="already exists"):
        vault.add(name="a", host="h", username="u", password=SECRET)
    with pytest.raises(VaultError, match="not found"):
        vault.delete("missing")


def test_key_import_from_path(isolated_vault, tmp_path):
    key_file = tmp_path / "id_test"
    key_file.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nfake-key-material-not-real\n-----END OPENSSH PRIVATE KEY-----\n")
    vault = Vault()
    public = vault.add(
        name="keyhost",
        host="192.168.1.10",
        username="deploy",
        private_key_path=str(key_file),
        passphrase="key-passphrase-secret",
    )
    assert public["auth_type"] == "key"
    assert public["has_private_key"] is True
    assert public["has_passphrase"] is True
    assert "fake-key-material-not-real" not in json.dumps(public)
    stored = vault.get_record("keyhost")
    assert "fake-key-material-not-real" in stored["private_key"]
    blob = (isolated_vault / "credentials.vault").read_bytes()
    assert b"fake-key-material-not-real" not in blob
    assert b"key-passphrase-secret" not in blob


def test_url_and_notes_are_public_not_secret(isolated_vault):
    vault = Vault()
    public = vault.add(
        name="site",
        username="debian",
        url="https://example.com",
        notes="web login",
        password=SECRET,
    )
    dumped = json.dumps(public)
    assert SECRET not in dumped
    assert public["url"] == "https://example.com"
    assert public["notes"] == "web login"
    assert public["host"] == "example.com"
    assert public["has_password"] is True


def test_public_credential_omits_secret_fields():
    record = {
        "name": "x",
        "host": "h",
        "port": 22,
        "username": "u",
        "auth_type": "password",
        "password": SECRET,
        "private_key": "KEYKEYKEY",
        "passphrase": "PPPPPPPP",
        "created_at": "t",
        "updated_at": "t",
    }
    public = public_credential(record)
    dumped = json.dumps(public)
    assert SECRET not in dumped
    assert "KEYKEYKEY" not in dumped
    assert "PPPPPPPP" not in dumped


def test_passphrase_backend_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("LINUX_MCP_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("LINUX_MCP_KEY_STORE", raising=False)
    monkeypatch.setenv("LINUX_MCP_VAULT_PASSPHRASE", "user-set-master-passphrase")
    reset_key_store_cache()
    vault = Vault(key_store=PassphraseKeyStore("user-set-master-passphrase"))
    vault.add(name="prod", host="10.1.1.1", username="root", password=SECRET)
    raw = (tmp_path / "credentials.vault").read_bytes()
    assert SECRET.encode() not in raw
    again = Vault(key_store=PassphraseKeyStore("user-set-master-passphrase"))
    names = [item["name"] for item in again.list_credentials()]
    assert names == ["prod"]
    with pytest.raises(VaultError, match="could not be decrypted"):
        Vault(key_store=PassphraseKeyStore("wrong-master-passphrase")).list_credentials()
