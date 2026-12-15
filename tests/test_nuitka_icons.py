from __future__ import annotations

import importlib.util
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = ROOT / "scripts" / "build_nuitka.py"


def _load_build_nuitka():
    spec = importlib.util.spec_from_file_location("build_nuitka", BUILD_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_targets_use_icon_folder_pngs():
    mod = _load_build_nuitka()
    mcp_icon = mod.TARGETS["mcp"]["icon"]
    cred_icon = mod.TARGETS["credentials"]["icon"]
    assert mcp_icon == ROOT / "icon" / "mcp.png"
    assert cred_icon == ROOT / "icon" / "secure.png"
    assert mcp_icon.is_file()
    assert cred_icon.is_file()
    assert mod.TARGETS["mcp"]["filename"] == "remote-connections.exe"
    assert mod.TARGETS["credentials"]["filename"] == "authentication.exe"
    assert mod.TARGETS["mcp"]["entry"].name == "remote-connections.py"
    assert mod.TARGETS["credentials"]["entry"].name == "authentication.py"


def test_png_wraps_as_ico_and_preserves_png():
    mod = _load_build_nuitka()
    png = (ROOT / "icon" / "secure.png").read_bytes()
    ico = mod.png_bytes_to_ico(png)
    reserved, ico_type, count = struct.unpack_from("<HHH", ico)
    assert reserved == 0
    assert ico_type == 1
    assert count == 1
    width, height, _colors, _reserved, planes, bit_count, size, offset = struct.unpack_from(
        "<BBBBHHII", ico, 6
    )
    assert width == 0  # 512px PNG stored as 256 sentinel
    assert height == 0
    assert planes == 1
    assert bit_count == 32
    assert size == len(png)
    assert offset == 22
    assert ico[offset:] == png


def test_missing_png_rejected():
    mod = _load_build_nuitka()
    try:
        mod.png_bytes_to_ico(b"not-a-png")
    except ValueError as exc:
        assert "PNG" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_dismiss_onefile_splash_deletes_feedback_file(tmp_path, monkeypatch):
    import tempfile

    from remote_connections.libs.core.splash import dismiss_onefile_splash

    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setenv("NUITKA_ONEFILE_PARENT", "4242")
    splash = tmp_path / "onefile_4242_splash_feedback.tmp"
    splash.write_text("splash", encoding="ascii")
    dismiss_onefile_splash()
    assert not splash.exists()
    dismiss_onefile_splash()


def test_dismiss_onefile_splash_noop_without_parent(tmp_path, monkeypatch):
    import tempfile

    from remote_connections.libs.core.splash import dismiss_onefile_splash

    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.delenv("NUITKA_ONEFILE_PARENT", raising=False)
    leftover = tmp_path / "onefile_1_splash_feedback.tmp"
    leftover.write_text("keep", encoding="ascii")
    dismiss_onefile_splash()
    assert leftover.exists()
