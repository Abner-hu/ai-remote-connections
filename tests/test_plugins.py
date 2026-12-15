from __future__ import annotations

import json
import socket
from unittest.mock import MagicMock, patch

import pytest

from remote_connections.libs.mcp_server import create_server
from remote_connections.libs.plugin.base import ProtocolError
from remote_connections.libs.plugin.registry import (
    available_plugins,
    iter_enabled,
    list_plugin_states,
    set_plugin_enabled,
)
from remote_connections.libs.protocols.ssh_client import SshError
from remote_connections.libs.protocols.telnet_client import probe_connection
from remote_connections.libs.vault.store import Vault, VaultError
from remote_connections.plugins.ssh import SshPlugin
from remote_connections.plugins.telnet import TelnetPlugin


def test_list_plugin_states_does_not_load_impl(monkeypatch, isolated_vault):
    from remote_connections.libs.plugin import registry

    def _fail(spec):
        raise AssertionError(f"should not load {spec}")

    monkeypatch.setattr(registry, "_load_class", _fail)
    states = registry.list_plugin_states()
    assert {item["id"] for item in states} == {"ssh", "telnet"}


def test_registry_source_does_not_import_mcp_or_paramiko():
    from pathlib import Path

    text = Path(list_plugin_states.__code__.co_filename).read_text(encoding="utf-8")
    assert "import mcp" not in text
    assert "mcp_types" not in text
    assert "paramiko" not in text
    assert "importlib.import_module" in text
    assert "from remote_connections.plugins.ssh" not in text
    assert "from remote_connections.plugins.telnet" not in text
    assert "from remote_connections.libs.plugin.host" not in text


def test_plugins_package_only_contains_protocol_impls():
    from pathlib import Path

    import remote_connections.plugins as pkg

    names = {path.name for path in Path(pkg.__file__).resolve().parent.glob("*.py")}
    assert names == {"__init__.py", "ssh.py", "telnet.py"}


def test_plugin_modules_only_register_tools():
    from pathlib import Path

    import remote_connections.plugins as pkg

    folder = Path(pkg.__file__).resolve().parent
    for name in ("ssh.py", "telnet.py"):
        text = (folder / name).read_text(encoding="utf-8")
        assert "import socket" not in text
        assert "import paramiko" not in text
        assert "libs.protocols." in text


def test_ssh_error_is_protocol_error():
    assert issubclass(SshError, ProtocolError)


def test_builtin_plugins_include_ssh_and_telnet():
    ids = {plugin.id for plugin in available_plugins()}
    assert ids == {"ssh", "telnet"}
    assert all(isinstance(plugin, (SshPlugin, TelnetPlugin)) for plugin in available_plugins())


def test_plugin_enable_list_persists_without_secrets(isolated_vault):
    listed = list_plugin_states()
    assert {item["id"] for item in listed} == {"ssh", "telnet"}
    assert all(item["enabled"] for item in listed)
    info = set_plugin_enabled("telnet", False)
    assert info["id"] == "telnet"
    assert info["enabled"] is False
    raw = (isolated_vault / "plugins.json").read_text(encoding="utf-8")
    payload = json.loads(raw)
    assert list(payload.keys()) == ["enabled"]
    assert payload["enabled"]["telnet"] is False
    assert json.loads(raw)["enabled"]["ssh"] is True
    enabled_ids = {plugin.id for plugin in iter_enabled()}
    assert enabled_ids == {"ssh"}


def test_unknown_plugin_rejected(isolated_vault):
    with pytest.raises(VaultError, match="Unknown plugin"):
        set_plugin_enabled("ftp", True)


def test_disabled_ssh_omits_ssh_tools(isolated_vault):
    set_plugin_enabled("ssh", False)
    set_plugin_enabled("telnet", True)
    names = {tool.name for tool in create_server()._tool_manager.list_tools()}
    assert "ssh_test" not in names
    assert "linux_memory" not in names
    assert "telnet_test" in names
    assert "plugins_list" in names
    assert "credentials_list" in names


def test_enabled_ssh_registers_linux_tools(isolated_vault):
    names = {tool.name for tool in create_server()._tool_manager.list_tools()}
    assert "ssh_test" in names
    assert "telnet_test" in names
    assert "telnet_run" in names


def test_telnet_test_connects_and_redacts(isolated_vault):
    secret = "telnet-secret-password-xyz"
    Vault().add(
        name="lab",
        host="192.168.65.100",
        username="debian",
        url="telnet://192.168.65.100:23",
        password=secret,
    )
    record = Vault().get_record("lab")

    class FakeSock:
        def recv(self, _n: int) -> bytes:
            return b"Welcome " + secret.encode() + b"\r\n"

        def settimeout(self, _t: float) -> None:
            return None

        def __enter__(self):
            return self

        def __exit__(self, *_exc) -> None:
            return None

    with patch("remote_connections.libs.protocols.telnet_client.socket.create_connection", return_value=FakeSock()):
        payload = probe_connection(record)
    dumped = json.dumps(payload)
    assert payload["ok"] is True
    assert payload["protocol"] == "telnet"
    assert payload["port"] == 23
    assert secret not in dumped
    assert "***" in payload["banner"]


def test_telnet_uses_port_23_for_ssh_url_credentials():
    record = {"name": "titan", "host": "192.168.65.100", "port": 22, "url": "ssh://192.168.65.100:22", "username": "debian"}
    captured = {}

    def fake_connect(address, timeout=None):
        captured["address"] = address
        sock = MagicMock()
        sock.recv.side_effect = TimeoutError()
        sock.__enter__.return_value = sock
        sock.__exit__.return_value = None
        return sock

    with patch("remote_connections.libs.protocols.telnet_client.socket.create_connection", side_effect=fake_connect):
        payload = probe_connection(record)
    assert captured["address"][0] == "192.168.65.100"
    assert captured["address"][1] == 23
    assert payload["ok"] is True


def test_telnet_error_is_protocol_error():
    record = {"name": "x", "host": "127.0.0.1", "url": "telnet://127.0.0.1:1", "username": "u"}
    with patch(
        "remote_connections.libs.protocols.telnet_client.socket.create_connection",
        side_effect=socket.error("refused"),
    ):
        with pytest.raises(ProtocolError, match="refused"):
            probe_connection(record)
