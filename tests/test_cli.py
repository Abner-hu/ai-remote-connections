from __future__ import annotations

import json

from remote_connections import load_remote_connections
from remote_connections.libs.vault.store import Vault

cli_main = load_remote_connections().run_cli


def test_vault_status_cli(isolated_vault, capsys):
    assert cli_main(["vault-status"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["credential_count"] == 0
    assert "password" not in payload


def test_list_after_add(isolated_vault, capsys):
    Vault().add(name="lan65", host="192.168.65.100", username="ops", password="super-secret-password-xyz")
    assert cli_main(["list-credentials"]) == 0
    out = capsys.readouterr().out
    assert "super-secret-password-xyz" not in out
    payload = json.loads(out)
    assert payload["credentials"][0]["host"] == "192.168.65.100"
