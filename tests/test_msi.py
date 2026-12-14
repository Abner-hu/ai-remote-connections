from __future__ import annotations

import importlib.util
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
WXS = ROOT / "installer" / "Product.wxs"
BUILD_MSI = ROOT / "scripts" / "build_msi.py"
NS = {"wix": "http://wixtoolset.org/schemas/v4/wxs"}


def _load_build_msi():
    spec = importlib.util.spec_from_file_location("build_msi", BUILD_MSI)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_wxs_is_per_machine_program_files():
    tree = ET.parse(WXS)
    package = tree.getroot().find("wix:Package", NS)
    assert package is not None
    assert package.get("Name") == "AI Remote Connections"
    assert package.get("Manufacturer") == "Hu Abner"
    assert package.get("Scope") == "perMachine"
    assert package.get("UpgradeCode") == _load_build_msi().UPGRADE_CODE
    assert package.get("Version") == "$(var.ProductVersion)"
    installdir = tree.find(".//wix:Directory[@Id='INSTALLDIR']", NS)
    assert installdir is not None
    assert installdir.get("Name") == "AI Remote Connections"
    parent = tree.find(".//wix:StandardDirectory[@Id='ProgramFiles64Folder']", NS)
    assert parent is not None
    assert parent.find("wix:Directory[@Id='INSTALLDIR']", NS) is not None


def test_wxs_shortcut_and_exes():
    tree = ET.parse(WXS)
    files = [node.get("Source") for node in tree.findall(".//wix:File", NS)]
    assert "remote-connections.exe" in files
    assert "authentication.exe" in files
    shortcut = tree.find(".//wix:Shortcut", NS)
    assert shortcut is not None
    assert shortcut.get("Target") == "[#AuthExeFile]"
    icon = tree.find(".//wix:Icon", NS)
    assert icon is not None
    assert icon.get("SourceFile") == "secure.ico"


def test_wxs_does_not_touch_user_vault():
    tree = ET.parse(WXS)
    xml = ET.tostring(tree.getroot(), encoding="unicode")
    forbidden = (
        "AppDataFolder",
        "LocalAppDataFolder",
        "credentials.vault",
        "ops.log",
        "totp.secret",
        "grants.json",
    )
    for needle in forbidden:
        assert needle not in xml
    directories = [node.get("Id") for node in tree.findall(".//wix:Directory", NS)]
    standard = [node.get("Id") for node in tree.findall(".//wix:StandardDirectory", NS)]
    assert "AppDataFolder" not in directories
    assert "LocalAppDataFolder" not in standard
    assert "ProgramFiles64Folder" in standard


def test_project_version_matches_package_and_msi_name():
    mod = _load_build_msi()
    from remote_connections import PRODUCT_NAME, __version__

    assert mod.project_version() == __version__
    assert mod.PRODUCT_NAME == PRODUCT_NAME
    assert mod.wix_version("0.1.0") == "0.1.0"
    assert mod.msi_filename("0.1.0") == "AI-Remote-Connections-0.1.0.msi"


def test_missing_exes_explain_how_to_build(tmp_path, monkeypatch):
    mod = _load_build_msi()
    monkeypatch.setattr(mod, "DIST", tmp_path)
    with pytest.raises(SystemExit, match="build_nuitka"):
        mod.ensure_payload()


def test_msi_example_configs_point_at_program_files():
    cursor = (ROOT / "examples" / "cursor.mcp.msi.json").read_text(encoding="utf-8")
    codex = (ROOT / "examples" / "codex.config.msi.toml").read_text(encoding="utf-8")
    marker = r"C:\\Program Files\\AI Remote Connections\\remote-connections.exe"
    assert marker in cursor
    assert marker in codex
    assert "password" not in cursor.lower()
    assert "totp" not in cursor.lower()
