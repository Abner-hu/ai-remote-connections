"""Qt6 credential window (PySide6). Tabs for password, key, plugins, and connections. Secrets are masked."""

from __future__ import annotations

import logging
import os
import sys
import traceback
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QImage, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from remote_connections import GUI_NAME, PRODUCT_NAME
from remote_connections.libs.ai_auth import (
    GRANT_MULTI,
    GRANT_ONCE,
    KIND_GRANT_AND_TOTP,
    KIND_TOTP,
    clear_grant,
    clear_gui_lock,
    list_grants,
    list_history,
    list_pending_requests,
    write_gui_lock,
    write_reply,
)
from remote_connections.libs.audit import record_event
from remote_connections.libs.credential_ops import (
    KEY_TABLE_HEADERS,
    PASSWORD_TABLE_HEADERS,
    key_table_rows,
    password_table_rows,
    public_summary,
    save_credential,
)
from remote_connections.authentication import dismiss_onefile_splash
from remote_connections.libs.paths import gui_crash_log_path
from remote_connections.libs.plugin.registry import list_plugin_states, set_plugin_enabled
from remote_connections.libs.totp import (
    InvalidTotp,
    begin_enroll,
    confirm_enroll,
    is_enrolled,
    qr_matrix,
    verify_totp,
)
from remote_connections.libs.vault import Vault, VaultError

log = logging.getLogger("remote_connections.libs.credential_gui")

NAME_ROLE = Qt.ItemDataRole.UserRole
GRANT_HEADERS = ("凭据", "授权", "更新时间", "操作")
HISTORY_HEADERS = ("时间", "凭据", "主机", "用户", "操作", "授权", "结果")
GRANT_LABELS = {GRANT_ONCE: "一次性", GRANT_MULTI: "多次使用"}
RESULT_LABELS = {
    "allowed": "允许",
    "denied": "拒绝",
    "timeout": "超时",
    "not_enrolled": "未登记 TOTP",
}


def _matrix_to_pixmap(matrix: list[list[bool]], min_pixels: int = 280) -> QPixmap:
    modules = len(matrix)
    scale = max(6, (min_pixels + modules - 1) // modules)
    size = modules * scale
    image = QImage(size, size, QImage.Format.Format_RGB32)
    image.fill(QColor("white"))
    black = QColor("black")
    for y, row in enumerate(matrix):
        for x, cell in enumerate(row):
            if not cell:
                continue
            for dy in range(scale):
                for dx in range(scale):
                    image.setPixelColor(x * scale + dx, y * scale + dy, black)
    return QPixmap.fromImage(image)


def _fill_masked_table(table: QTableWidget, rows: list[dict]) -> None:
    table.setRowCount(len(rows))
    for index, row in enumerate(rows):
        values = (
            str(row.get("username") or ""),
            str(row.get("secret_mask") or ""),
            str(row.get("url") or ""),
            str(row.get("notes") or ""),
        )
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            if column == 0:
                item.setData(NAME_ROLE, row.get("name") or "")
            table.setItem(index, column, item)


def _readonly_item(text: str) -> QTableWidgetItem:
    item = QTableWidgetItem(text)
    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
    return item


class EnrollDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Add TOTP — scan QR code")
        self.setModal(True)
        self.setMinimumWidth(420)
        pending = begin_enroll()
        self._secret = pending["secret"]
        layout = QVBoxLayout(self)
        caption = QLabel(
            "使用 Google Authenticator 扫描此二维码添加 TOTP。\n"
            "Scan this QR code with Google Authenticator to add TOTP, then enter the 6-digit code."
        )
        caption.setWordWrap(True)
        caption.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(caption)
        qr_label = QLabel()
        qr_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        qr_label.setMinimumSize(280, 280)
        try:
            qr_label.setPixmap(_matrix_to_pixmap(qr_matrix(pending["uri"])))
        except Exception as exc:  # noqa: BLE001
            log.exception("TOTP QR generation failed")
            qr_label.setText(str(exc))
        layout.addWidget(qr_label)

        self._secret_edit = QLineEdit(self._secret)
        self._secret_edit.setReadOnly(True)
        self._secret_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._secret_edit.setVisible(False)
        show = QPushButton("Can't scan? Show setup key")
        show.setCheckable(True)
        show.toggled.connect(self._toggle_setup_key)
        layout.addWidget(show)
        layout.addWidget(self._secret_edit)

        self.code_edit = QLineEdit()
        self.code_edit.setMaxLength(6)
        self.code_edit.setPlaceholderText("6-digit code")
        form = QFormLayout()
        form.addRow("Authenticator code", self.code_edit)
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._confirm)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _toggle_setup_key(self, checked: bool) -> None:
        self._secret_edit.setVisible(checked)
        self._secret_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )

    def _confirm(self) -> None:
        try:
            confirm_enroll(self._secret, self.code_edit.text())
        except InvalidTotp as exc:
            QMessageBox.critical(self, "TOTP", str(exc))
            return
        self.accept()


class UnlockDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Unlock credentials")
        self.setModal(True)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Enter the current Google Authenticator code to open the credential window."))
        self.code_edit = QLineEdit()
        self.code_edit.setMaxLength(6)
        self.code_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.code_edit.setPlaceholderText("6-digit TOTP")
        form = QFormLayout()
        form.addRow("TOTP", self.code_edit)
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._unlock)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _unlock(self) -> None:
        if not verify_totp(self.code_edit.text()):
            record_event("gui", "unlock", ok=False)
            QMessageBox.critical(self, "TOTP", "TOTP is invalid or expired.")
            return
        record_event("gui", "unlock", ok=True)
        self.accept()


class GrantDialog(QDialog):
    """First AI request for a credential: one-time vs multi-use."""

    def __init__(self, request: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.grant_mode: str | None = None
        self.setWindowTitle("AI 连接授权")
        self.setModal(True)
        self.setMinimumWidth(440)
        layout = QVBoxLayout(self)
        caption = QLabel(
            f"凭据: {request.get('credential_name') or ''}\n"
            f"主机: {request.get('host') or ''}\n"
            f"用户: {request.get('username') or ''}\n"
            f"操作: {request.get('tool') or ''}\n\n"
            "一次性：之后每次 AI 连接都要在本窗口输入 TOTP。\n"
            "多次使用：之后 AI 连接跳过 TOTP，直到你在「连接」页关闭。"
        )
        caption.setWordWrap(True)
        layout.addWidget(caption)
        buttons = QHBoxLayout()
        self.once_btn = QPushButton("一次性")
        self.multi_btn = QPushButton("多次使用")
        self.deny_btn = QPushButton("拒绝")
        self.once_btn.clicked.connect(lambda: self._choose(GRANT_ONCE))
        self.multi_btn.clicked.connect(lambda: self._choose(GRANT_MULTI))
        self.deny_btn.clicked.connect(self.reject)
        buttons.addWidget(self.once_btn)
        buttons.addWidget(self.multi_btn)
        buttons.addWidget(self.deny_btn)
        layout.addLayout(buttons)

    def _choose(self, mode: str) -> None:
        self.grant_mode = mode
        self.accept()


class TotpPromptDialog(QDialog):
    """Collect TOTP in this app. Never writes the digits to disk or chat."""

    def __init__(self, request: dict[str, Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("输入 TOTP")
        self.setModal(True)
        layout = QVBoxLayout(self)
        caption = QLabel(
            f"凭据 {request.get('credential_name') or ''} 连接 "
            f"{request.get('host') or ''} 需要当前 Google Authenticator 验证码。\n"
            "在此输入，不要发给聊天。"
        )
        caption.setWordWrap(True)
        layout.addWidget(caption)
        self.code_edit = QLineEdit()
        self.code_edit.setMaxLength(6)
        self.code_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.code_edit.setPlaceholderText("6-digit TOTP")
        form = QFormLayout()
        form.addRow("TOTP", self.code_edit)
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._confirm)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _confirm(self) -> None:
        if not verify_totp(self.code_edit.text()):
            record_event("gui", "ai_totp", ok=False)
            QMessageBox.critical(self, "TOTP", "TOTP is invalid or expired.")
            self.code_edit.clear()
            return
        record_event("gui", "ai_totp", ok=True)
        self.code_edit.clear()
        self.accept()


class AddPasswordDialog(QDialog):
    def __init__(self, vault: Vault, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.vault = vault
        self.setWindowTitle("添加密码")
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.name_edit = QLineEdit()
        self.username_edit = QLineEdit()
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("ssh://192.168.65.100:22 或 https://example.com")
        self.notes_edit = QLineEdit()
        form.addRow("名称", self.name_edit)
        form.addRow("用户名", self.username_edit)
        form.addRow("密码", self.password_edit)
        form.addRow("网址", self.url_edit)
        form.addRow("备注", self.notes_edit)
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _save(self) -> None:
        try:
            public = save_credential(
                name=self.name_edit.text(),
                username=self.username_edit.text(),
                url=self.url_edit.text() or None,
                notes=self.notes_edit.text(),
                password=self.password_edit.text() or None,
                vault=self.vault,
            )
        except VaultError as exc:
            record_event("gui", "save", ok=False, error=str(exc), name=self.name_edit.text().strip())
            QMessageBox.critical(self, "凭据", str(exc))
            return
        self.password_edit.clear()
        record_event("gui", "save", ok=True, **{k: v for k, v in public.items() if k != "notes"})
        QMessageBox.information(self, "凭据", public_summary(public))
        self.accept()


class AddKeyDialog(QDialog):
    def __init__(self, vault: Vault, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.vault = vault
        self.setWindowTitle("添加密钥")
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.name_edit = QLineEdit()
        self.username_edit = QLineEdit()
        self.key_path_edit = QLineEdit()
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("ssh://192.168.65.100:22")
        self.notes_edit = QLineEdit()
        self.passphrase_edit = QLineEdit()
        self.passphrase_edit.setEchoMode(QLineEdit.EchoMode.Password)
        key_row = QWidget()
        key_row_layout = QHBoxLayout(key_row)
        key_row_layout.setContentsMargins(0, 0, 0, 0)
        key_row_layout.addWidget(self.key_path_edit, 1)
        browse = QPushButton("浏览…")
        browse.clicked.connect(self._browse)
        key_row_layout.addWidget(browse)
        form.addRow("名称", self.name_edit)
        form.addRow("用户名", self.username_edit)
        form.addRow("密钥", key_row)
        form.addRow("网址", self.url_edit)
        form.addRow("备注", self.notes_edit)
        form.addRow("密钥口令", self.passphrase_edit)
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(self, "选择私钥文件")
        if path:
            self.key_path_edit.setText(path)

    def _save(self) -> None:
        try:
            public = save_credential(
                name=self.name_edit.text(),
                username=self.username_edit.text(),
                url=self.url_edit.text() or None,
                notes=self.notes_edit.text(),
                key_path=self.key_path_edit.text() or None,
                passphrase=self.passphrase_edit.text() or None,
                vault=self.vault,
            )
        except VaultError as extra:
            record_event("gui", "save", ok=False, error=str(extra), name=self.name_edit.text().strip())
            QMessageBox.critical(self, "凭据", str(extra))
            return
        self.passphrase_edit.clear()
        record_event("gui", "save", ok=True, **{k: v for k, v in public.items() if k != "notes"})
        QMessageBox.information(self, "凭据", public_summary(public))
        self.accept()


def _make_table(headers: tuple[str, ...]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(list(headers))
    table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    return table


class CredentialWindow(QMainWindow):
    def __init__(self, vault: Vault | None = None) -> None:
        super().__init__()
        self.vault = vault or Vault()
        self._handling_request = False
        self.setWindowTitle(f"{PRODUCT_NAME} — {GUI_NAME}")
        self.resize(960, 560)
        self._build()
        self.refresh()

    def _build(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._password_page(), "密码")
        self.tabs.addTab(self._key_page(), "密钥")
        self.tabs.addTab(self._plugin_page(), "插件")
        self.tabs.addTab(self._connection_page(), "连接")
        layout.addWidget(self.tabs, 1)
        self.status = QLabel("")
        layout.addWidget(self.status)
        path_label = QLabel(f"加密保险库: {self.vault.path}")
        path_label.setStyleSheet("color: #555;")
        layout.addWidget(path_label)
        self._poll = QTimer(self)
        self._poll.setInterval(400)
        self._poll.timeout.connect(self._poll_pending)
        self._poll.start()

    def _password_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        buttons = QHBoxLayout()
        add = QPushButton("添加密码")
        add.clicked.connect(self._add_password)
        buttons.addWidget(add)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.password_table = _make_table(PASSWORD_TABLE_HEADERS)
        layout.addWidget(self.password_table, 1)
        return page

    def _key_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        buttons = QHBoxLayout()
        add = QPushButton("添加密钥")
        add.clicked.connect(self._add_key)
        buttons.addWidget(add)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.key_table = _make_table(KEY_TABLE_HEADERS)
        layout.addWidget(self.key_table, 1)
        return page

    def _plugin_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        hint = QLabel("启用或关闭连接协议。SSH 与 Telnet 以相同方式加载。更改后请重启 MCP 服务器。")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.plugin_table = QTableWidget(0, 4)
        self.plugin_table.setHorizontalHeaderLabels(("插件", "协议", "已启用", "说明"))
        self.plugin_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.plugin_table.verticalHeader().setVisible(False)
        self.plugin_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.plugin_table, 1)
        return page

    def _connection_page(self) -> QWidget:
        page = QWidget()
        self.connection_page = page
        layout = QVBoxLayout(page)
        grant_hint = QLabel(
            "多次使用会让之后的 AI 连接跳过 TOTP。可在此关闭，下次连接会再次询问并需要验证码。"
        )
        grant_hint.setWordWrap(True)
        layout.addWidget(grant_hint)
        self.grant_table = _make_table(GRANT_HEADERS)
        layout.addWidget(self.grant_table)
        history_hint = QLabel("AI 请求过的每一次连接（不含密码、密钥或 TOTP）。")
        history_hint.setWordWrap(True)
        layout.addWidget(history_hint)
        self.history_table = _make_table(HISTORY_HEADERS)
        layout.addWidget(self.history_table, 1)
        return page

    def refresh(self) -> None:
        self._refresh_credential_tables()
        self._refresh_plugins()
        self._refresh_connections()

    def _refresh_credential_tables(self) -> None:
        try:
            passwords = password_table_rows(self.vault)
            keys = key_table_rows(self.vault)
        except VaultError as exc:
            self.status.setText(str(exc))
            return
        _fill_masked_table(self.password_table, passwords)
        _fill_masked_table(self.key_table, keys)
        self.status.setText(f"密码 {len(passwords)} 条，密钥 {len(keys)} 条")
        record_event(
            "gui",
            "list",
            password_count=len(passwords),
            key_count=len(keys),
            names=[row.get("name") for row in passwords + keys],
        )

    def _refresh_plugins(self) -> None:
        states = list_plugin_states()
        self.plugin_table.setRowCount(len(states))
        for index, info in enumerate(states):
            name_item = QTableWidgetItem(str(info.get("title") or info.get("id")))
            name_item.setFlags(name_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            name_item.setData(NAME_ROLE, info.get("id"))
            proto_item = QTableWidgetItem(str(info.get("id") or ""))
            proto_item.setFlags(proto_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            desc_item = QTableWidgetItem(str(info.get("description") or ""))
            desc_item.setFlags(desc_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            checkbox = QCheckBox()
            checkbox.blockSignals(True)
            checkbox.setChecked(bool(info.get("enabled")))
            checkbox.blockSignals(False)
            plugin_id = str(info.get("id") or "")
            checkbox.stateChanged.connect(lambda state, pid=plugin_id: self._toggle_plugin(pid, state))
            self.plugin_table.setItem(index, 0, name_item)
            self.plugin_table.setItem(index, 1, proto_item)
            self.plugin_table.setCellWidget(index, 2, checkbox)
            self.plugin_table.setItem(index, 3, desc_item)

    def _refresh_connections(self) -> None:
        grants = list_grants()
        self.grant_table.setRowCount(len(grants))
        for index, row in enumerate(grants):
            name = str(row.get("credential_name") or "")
            mode = str(row.get("mode") or "")
            self.grant_table.setItem(index, 0, _readonly_item(name))
            self.grant_table.setItem(index, 1, _readonly_item(GRANT_LABELS.get(mode, mode)))
            self.grant_table.setItem(index, 2, _readonly_item(str(row.get("updated_at") or "")))
            if mode == GRANT_MULTI:
                button = QPushButton("关闭多次使用")
                button.clicked.connect(lambda _checked=False, cred=name: self._revoke_multi(cred))
                self.grant_table.setCellWidget(index, 3, button)
            else:
                self.grant_table.setCellWidget(index, 3, None)
                self.grant_table.setItem(index, 3, _readonly_item("—"))
        history = list_history()
        self.history_table.setRowCount(len(history))
        for index, row in enumerate(history):
            values = (
                str(row.get("ts") or ""),
                str(row.get("credential_name") or ""),
                str(row.get("host") or ""),
                str(row.get("username") or ""),
                str(row.get("tool") or ""),
                GRANT_LABELS.get(str(row.get("grant_mode") or ""), str(row.get("grant_mode") or "") or "—"),
                RESULT_LABELS.get(str(row.get("result") or ""), str(row.get("result") or "")),
            )
            for column, value in enumerate(values):
                self.history_table.setItem(index, column, _readonly_item(value))

    def _revoke_multi(self, credential_name: str) -> None:
        reply = QMessageBox.question(
            self,
            "连接",
            f"关闭「{credential_name}」的多次使用？下次 AI 连接将再次询问并需要 TOTP。",
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        if clear_grant(credential_name):
            record_event("gui", "grant_revoke", credential_name=credential_name)
            self.status.setText(f"已关闭 {credential_name} 的多次使用。")
        self._refresh_connections()

    def _poll_pending(self) -> None:
        if self._handling_request:
            return
        pending = list_pending_requests()
        if not pending:
            return
        self._handling_request = True
        try:
            _bring_to_front(self)
            self.tabs.setCurrentWidget(self.connection_page)
            self._answer_request(pending[0])
            self._refresh_connections()
        finally:
            self._handling_request = False

    def _answer_request(self, request: dict[str, Any]) -> None:
        request_id = str(request.get("id") or "")
        if not request_id:
            return
        kind = str(request.get("kind") or "")
        grant_mode: str | None = None
        if kind == KIND_GRANT_AND_TOTP:
            dialog = GrantDialog(request, self)
            _bring_to_front(dialog)
            if dialog.exec() != QDialog.DialogCode.Accepted or dialog.grant_mode not in (GRANT_ONCE, GRANT_MULTI):
                write_reply(request_id, ok=False, cancelled=True)
                return
            grant_mode = dialog.grant_mode
        elif kind != KIND_TOTP:
            write_reply(request_id, ok=False, cancelled=True)
            return
        totp = TotpPromptDialog(request, self)
        _bring_to_front(totp)
        if totp.exec() != QDialog.DialogCode.Accepted:
            write_reply(request_id, ok=False, grant_mode=grant_mode, cancelled=True)
            return
        write_reply(request_id, ok=True, grant_mode=grant_mode, totp_ok=True)

    def _toggle_plugin(self, plugin_id: str, state: int) -> None:
        enabled = state == Qt.CheckState.Checked.value
        try:
            set_plugin_enabled(plugin_id, enabled)
        except VaultError as exc:
            QMessageBox.critical(self, "插件", str(exc))
            return
        record_event("gui", "plugin", plugin_id=plugin_id, enabled=enabled)
        self.status.setText(f"插件 {plugin_id} 已{'启用' if enabled else '停用'}。重启 MCP 服务器后工具列表生效。")

    def _add_password(self) -> None:
        dialog = AddPasswordDialog(self.vault, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.refresh()

    def _add_key(self) -> None:
        dialog = AddKeyDialog(self.vault, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.refresh()


def _bring_to_front(widget: QWidget) -> None:
    dismiss_onefile_splash()
    widget.show()
    widget.raise_()
    widget.activateWindow()
    if os.name != "nt":
        return
    try:
        import ctypes

        hwnd = int(widget.winId())
        ctypes.windll.user32.ShowWindow(hwnd, 9)
        ctypes.windll.user32.SetForegroundWindow(hwnd)
    except Exception:  # noqa: BLE001
        return


def _write_crash_log(text: str) -> str:
    path = gui_crash_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def _show_crash(message: str) -> None:
    app = QApplication.instance() or QApplication(sys.argv)
    box = QMessageBox()
    box.setIcon(QMessageBox.Icon.Critical)
    box.setWindowTitle(GUI_NAME)
    box.setText("The credential window failed to start.")
    box.setInformativeText(message[:2000])
    box.setStandardButtons(QMessageBox.StandardButton.Ok)
    _bring_to_front(box)
    box.exec()


def _gate_window() -> bool:
    dialog = EnrollDialog() if not is_enrolled() else UnlockDialog()
    _bring_to_front(dialog)
    return dialog.exec() == QDialog.DialogCode.Accepted


def run() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    app = QApplication.instance() or QApplication(sys.argv)
    dismiss_onefile_splash()
    write_gui_lock()
    try:
        if not _gate_window():
            raise SystemExit(0)
        window = CredentialWindow()
        _bring_to_front(window)
        dismiss_onefile_splash()
        raise SystemExit(app.exec())
    finally:
        clear_gui_lock()


def main() -> None:
    try:
        run()
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        log.exception("Credential GUI failed to start")
        detail = f"{type(exc).__name__}: {exc}"
        try:
            path = _write_crash_log(f"{detail}\n\n{traceback.format_exc()}")
            detail = f"{detail}\n\nLog: {path}"
        except Exception:  # noqa: BLE001
            pass
        try:
            _show_crash(detail)
        except Exception:  # noqa: BLE001
            pass
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
