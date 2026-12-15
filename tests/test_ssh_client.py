from __future__ import annotations

import pytest

from remote_connections.libs.core.redact import looks_like_private_key, redact_text
from remote_connections.libs.protocols.ssh_client import SshError, _assert_safe_remote_path


@pytest.mark.parametrize(
    "path",
    [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d/acme",
        "/root/.ssh/id_ed25519",
        "/home/ubuntu/.ssh/id_rsa",
        "relative/path",
        "/tmp/../etc/shadow",
    ],
)
def test_blocked_paths(path):
    with pytest.raises(SshError):
        _assert_safe_remote_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "/var/log/syslog",
        "/etc/os-release",
        "/home/ubuntu/.ssh/authorized_keys",
        "/home/ubuntu/.ssh/id_ed25519.pub",
        "/etc/hostname",
    ],
)
def test_allowed_paths(path):
    _assert_safe_remote_path(path)


def test_private_key_detection():
    assert looks_like_private_key("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
    assert not looks_like_private_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI comment")


def test_redact_known_secrets():
    text = "failed password super-secret-password-xyz for user"
    assert "super-secret-password-xyz" not in redact_text(text, ["super-secret-password-xyz"])
    assert "***" in redact_text(text, ["super-secret-password-xyz"])
