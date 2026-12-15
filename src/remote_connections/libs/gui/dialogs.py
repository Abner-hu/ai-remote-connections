"""Dialogs for the Authentication window: TOTP enroll/unlock, AI grant, add credential."""

from __future__ import annotations

import logging
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QImage, QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from remote_connections.libs.auth.grants import GRANT_MULTI, GRANT_ONCE
from remote_connections.libs.auth.totp import InvalidTotp, begin_enroll, confirm_enroll, qr_matrix, verify_totp
from remote_connections.libs.core.audit import record_event
from remote_connections.libs.vault.credentials import public_summary, save_credential
from remote_connections.libs.vault.store import Vault, VaultError

log = logging.getLogger("remote_connections.libs.gui.dialogs")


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
            "一次性：仅本次连接。下次 AI 连接会再问一次。\n"
            "多次使用：之后 AI 连接不再询问，直到你在「连接」页关闭。"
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
