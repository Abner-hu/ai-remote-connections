from __future__ import annotations

import json
import subprocess
import sys

import pytest

from remote_connections.libs.vault.credentials import (
    KEY_TABLE_HEADERS,
    PASSWORD_TABLE_HEADERS,
    SECRET_MASK,
    key_table_rows,
    password_table_rows,
    public_summary,
    save_credential,
    table_rows,
)
from remote_connections.libs.vault.store import Vault, VaultError


SECRET = "gui-secret-password-xyz"


def test_gui_save_add_and_update_never_exposes_secret(isolated_vault):
    vault = Vault()
    added = save_credential(
        name="lan65",
        host="192.168.65.100",
        username="debian",
        password=SECRET,
        vault=vault,
    )
    dumped = json.dumps(added)
    assert SECRET not in dumped
    assert added["has_password"] is True
    assert "gui-secret" not in public_summary(added)

    updated = save_credential(
        name="lan65",
        host="192.168.65.100",
        username="debian",
        port=22,
        password="another-gui-secret-password",
        vault=vault,
    )
    assert "another-gui-secret-password" not in json.dumps(updated)
    listed = vault.list_credentials()
    assert listed[0]["host"] == "192.168.65.100"
    raw = (isolated_vault / "credentials.vault").read_bytes()
    assert SECRET.encode() not in raw
    assert b"another-gui-secret-password" not in raw


def test_gui_update_keeps_password_when_blank(isolated_vault):
    vault = Vault()
    save_credential(name="a", host="h1", username="u", password=SECRET, vault=vault)
    save_credential(name="a", host="h2", username="u", password=None, vault=vault)
    stored = vault.get_record("a")
    assert stored["host"] == "h2"
    assert stored["password"] == SECRET


def test_table_rows_are_metadata_only(isolated_vault):
    vault = Vault()
    save_credential(name="lan65", host="192.168.65.100", username="debian", password=SECRET, vault=vault)
    rows = table_rows(vault)
    dumped = json.dumps(rows)
    assert SECRET not in dumped
    assert rows[0]["name"] == "lan65"
    assert rows[0]["host"] == "192.168.65.100"
    assert rows[0]["has_password"] is True
    assert rows[0]["has_private_key"] is False
    assert "password" not in rows[0]
    assert "private_key" not in rows[0]


def test_password_and_key_tabs_mask_secrets(isolated_vault, tmp_path):
    vault = Vault()
    save_credential(
        name="web",
        username="debian",
        url="ssh://192.168.65.100:22",
        notes="titan box",
        password=SECRET,
        vault=vault,
    )
    key_file = tmp_path / "id_test"
    key_file.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nfake-gui-key-material\n-----END OPENSSH PRIVATE KEY-----\n")
    save_credential(
        name="deploy",
        username="deploy",
        url="ssh://10.0.0.9:22",
        notes="ci",
        key_path=str(key_file),
        vault=vault,
    )
    passwords = password_table_rows(vault)
    keys = key_table_rows(vault)
    dumped = json.dumps(passwords) + json.dumps(keys)
    assert SECRET not in dumped
    assert "fake-gui-key-material" not in dumped
    assert PASSWORD_TABLE_HEADERS == ("用户名", "密码", "网址", "备注")
    assert KEY_TABLE_HEADERS == ("用户名", "密钥", "网址", "备注")
    assert passwords[0]["username"] == "debian"
    assert passwords[0]["secret_mask"] == SECRET_MASK
    assert passwords[0]["url"] == "ssh://192.168.65.100:22"
    assert passwords[0]["notes"] == "titan box"
    assert keys[0]["username"] == "deploy"
    assert keys[0]["secret_mask"] == SECRET_MASK
    assert "private_key" not in keys[0]


def test_gui_module_does_not_import_mcp_or_paramiko():
    script = (
        "import sys; import remote_connections.libs.gui.window; "
        "bad=[n for n in sys.modules if n=='mcp' or n.startswith('mcp.') "
        "or n=='mcp_types' or n=='paramiko' or n.startswith('paramiko.')]; "
        "raise SystemExit(0 if not bad else 'imported '+','.join(sorted(bad)))"
    )
    completed = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stdout + completed.stderr


def test_gui_add_requires_secret(isolated_vault):
    vault = Vault()
    with pytest.raises(VaultError):
        save_credential(name="empty", host="h", username="u", vault=vault)


def test_qt_tabs_mask_secrets_and_list_plugins(isolated_vault, monkeypatch):
    pytest.importorskip("PySide6.QtWidgets")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QCheckBox

    from remote_connections.libs.gui.window import CredentialWindow

    app = QApplication.instance() or QApplication(["linux-mcp-test"])
    vault = Vault()
    save_credential(
        name="lan65",
        username="debian",
        url="ssh://192.168.65.100:22",
        notes="lab",
        password=SECRET,
        vault=vault,
    )
    window = CredentialWindow(vault=vault)
    assert window.windowTitle() == "AI Remote Connections — Authentication"
    assert [window.tabs.tabText(i) for i in range(window.tabs.count())] == ["密码", "密钥", "插件", "连接"]
    headers = [window.password_table.horizontalHeaderItem(i).text() for i in range(window.password_table.columnCount())]
    assert headers == ["用户名", "密码", "网址", "备注"]
    key_headers = [window.key_table.horizontalHeaderItem(i).text() for i in range(window.key_table.columnCount())]
    assert key_headers == ["用户名", "密钥", "网址", "备注"]
    assert window.password_table.rowCount() == 1
    assert window.password_table.item(0, 0).text() == "debian"
    assert window.password_table.item(0, 1).text() == SECRET_MASK
    assert SECRET not in window.password_table.item(0, 1).text()
    assert window.password_table.item(0, 2).text() == "ssh://192.168.65.100:22"
    assert window.password_table.item(0, 3).text() == "lab"
    plugin_ids = [
        window.plugin_table.item(row, 1).text() for row in range(window.plugin_table.rowCount())
    ]
    assert plugin_ids == ["ssh", "telnet"]
    checkbox = window.plugin_table.cellWidget(0, 2)
    assert isinstance(checkbox, QCheckBox)
    assert checkbox.isChecked()
    window.close()
    app.processEvents()


def test_connection_tab_lists_history_and_revokes_multi_use(isolated_vault, monkeypatch):
    pytest.importorskip("PySide6.QtWidgets")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QLabel, QMessageBox, QPushButton

    from remote_connections.libs.auth.grants import GRANT_MULTI, GRANT_ONCE, grant_mode_for, save_grant
    from remote_connections.libs.auth.history import append_history
    from remote_connections.libs.gui.dialogs import GrantDialog
    from remote_connections.libs.gui.window import CredentialWindow

    app = QApplication.instance() or QApplication(["linux-mcp-test"])
    vault = Vault()
    save_grant("lan65", GRANT_MULTI)
    save_grant("once-box", GRANT_ONCE)
    append_history(
        {
            "credential_name": "lan65",
            "host": "192.168.65.100",
            "username": "debian",
            "tool": "ssh_test",
            "grant_mode": GRANT_MULTI,
            "result": "allowed",
            "totp": "999111",
            "password": "gui-secret-password-xyz",
        }
    )
    window = CredentialWindow(vault=vault)
    grant_headers = [window.grant_table.horizontalHeaderItem(i).text() for i in range(window.grant_table.columnCount())]
    assert grant_headers == ["凭据", "授权", "更新时间", "操作"]
    history_headers = [
        window.history_table.horizontalHeaderItem(i).text() for i in range(window.history_table.columnCount())
    ]
    assert history_headers == ["时间", "凭据", "主机", "用户", "操作", "授权", "结果"]
    assert window.history_table.rowCount() == 1
    assert window.history_table.item(0, 1).text() == "lan65"
    assert window.history_table.item(0, 2).text() == "192.168.65.100"
    assert "999111" not in window.history_table.item(0, 1).text()
    names = {window.grant_table.item(row, 0).text(): row for row in range(window.grant_table.rowCount())}
    assert "lan65" in names
    multi_row = names["lan65"]
    assert window.grant_table.item(multi_row, 1).text() == "多次使用"
    button = window.grant_table.cellWidget(multi_row, 3)
    assert isinstance(button, QPushButton)
    assert button.text() == "关闭多次使用"
    monkeypatch.setattr(
        "remote_connections.libs.gui.window.QMessageBox.question",
        lambda *args, **kwargs: QMessageBox.StandardButton.Yes,
    )
    button.click()
    app.processEvents()
    assert grant_mode_for("lan65") is None
    remaining = {window.grant_table.item(row, 0).text() for row in range(window.grant_table.rowCount())}
    assert "lan65" not in remaining
    dialog = GrantDialog(
        {"credential_name": "lan65", "host": "192.168.65.100", "username": "debian", "tool": "ssh_test"}
    )
    assert dialog.once_btn.text() == "一次性"
    assert dialog.multi_btn.text() == "多次使用"
    assert dialog.deny_btn.text() == "拒绝"
    caption = "\n".join(widget.text() for widget in dialog.findChildren(QLabel))
    assert "仅本次连接" in caption
    assert "TOTP" not in caption
    window.close()
    dialog.close()
    app.processEvents()


def test_grant_choice_writes_reply_without_totp_prompt(isolated_vault, monkeypatch):
    pytest.importorskip("PySide6.QtWidgets")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QDialog

    import remote_connections.libs.gui.window as gui_mod
    import remote_connections.libs.gui.dialogs as dialogs_mod
    from remote_connections.libs.auth.grants import GRANT_ONCE
    from remote_connections.libs.auth.ipc import KIND_GRANT, KIND_TOTP, write_request
    from remote_connections.libs.core.paths import pending_dir
    from remote_connections.libs.gui.dialogs import GrantDialog
    from remote_connections.libs.gui.window import CredentialWindow

    assert not hasattr(gui_mod, "TotpPromptDialog")
    assert not hasattr(dialogs_mod, "TotpPromptDialog")

    class AcceptOnce(GrantDialog):
        def exec(self):  # noqa: A003
            self.grant_mode = GRANT_ONCE
            return QDialog.DialogCode.Accepted

    monkeypatch.setattr(gui_mod, "GrantDialog", AcceptOnce)
    app = QApplication.instance() or QApplication(["linux-mcp-test"])
    window = CredentialWindow(vault=Vault())
    request_id = write_request(
        kind=KIND_GRANT, credential_name="lab", tool="ssh_test", host="h", username="u"
    )
    window._answer_request(
        {
            "id": request_id,
            "kind": KIND_GRANT,
            "credential_name": "lab",
            "tool": "ssh_test",
            "host": "h",
            "username": "u",
        }
    )
    reply = json.loads((pending_dir() / f"{request_id}.rep.json").read_text(encoding="utf-8"))
    assert reply["ok"] is True
    assert reply["grant_mode"] == GRANT_ONCE
    assert reply.get("cancelled") is False
    assert reply.get("totp_ok") is False
    dumped = json.dumps(reply)
    assert "123456" not in dumped
    assert '"totp":' not in dumped

    legacy_id = write_request(
        kind=KIND_TOTP, credential_name="lab", tool="ssh_test", host="h", username="u"
    )
    window._answer_request(
        {
            "id": legacy_id,
            "kind": KIND_TOTP,
            "credential_name": "lab",
            "tool": "ssh_test",
            "host": "h",
            "username": "u",
        }
    )
    legacy = json.loads((pending_dir() / f"{legacy_id}.rep.json").read_text(encoding="utf-8"))
    assert legacy["ok"] is True
    assert legacy["grant_mode"] == GRANT_ONCE
    window.close()
    app.processEvents()


def test_showing_main_window_closes_onefile_splash(isolated_vault, monkeypatch, tmp_path):
    pytest.importorskip("PySide6.QtWidgets")
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    import tempfile

    from PySide6.QtWidgets import QApplication

    from remote_connections.libs.gui.window import CredentialWindow, _bring_to_front

    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setenv("NUITKA_ONEFILE_PARENT", "99")
    splash = tmp_path / "onefile_99_splash_feedback.tmp"
    splash.write_text("splash", encoding="ascii")
    app = QApplication.instance() or QApplication(["linux-mcp-test"])
    window = CredentialWindow(vault=Vault())
    _bring_to_front(window)
    app.processEvents()
    assert not splash.exists()
    window.close()
    app.processEvents()
