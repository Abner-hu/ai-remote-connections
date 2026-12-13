"""Nuitka onefile builds: MCP stdio server and the credential GUI, separately."""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
DIST = ROOT / "dist"
ICON_DIR = ROOT / "icon"

TARGETS = {
    "mcp": {
        "entry": SRC / "remote_connections" / "remote-connections.py",
        "filename": "remote-connections.exe",
        "console": "force",
        "icon": ICON_DIR / "mcp.png",
        "plugins": [],
        "include_modules": [],
        "include_packages": [
            "remote_connections",
            "mcp",
            "mcp.server",
            "keyring",
            "keyring.backends",
            "paramiko",
            "cryptography",
            "nacl",
            "bcrypt",
        ],
        "nofollow": ["pytest", "nuitka", "pygments", "tkinter", "IPython", "PySide6", "PyQt6"],
    },
    "credentials": {
        "entry": SRC / "remote_connections" / "authentication.py",
        "filename": "authentication.exe",
        "console": "disable",
        "icon": ICON_DIR / "secure.png",
        "splash": ICON_DIR / "secure.png",
        "plugins": ["pyside6"],
        "include_packages": [
            "remote_connections",
            "keyring",
            "keyring.backends",
            "cryptography",
            "PySide6",
            "shiboken6",
            "qrcode",
        ],
        "include_modules": [],
        "nofollow": ["pytest", "nuitka", "mcp", "paramiko", "pygments", "IPython", "tkinter", "PyQt6"],
    },
}

_PNG_SIG = b"\x89PNG\r\n\x1a\n"


def png_bytes_to_ico(png: bytes) -> bytes:
    """Wrap a PNG as a single-image ICO (PNG-in-ICO, Windows Vista+)."""
    if not png.startswith(_PNG_SIG) or len(png) < 24:
        raise ValueError("icon is not a PNG")
    width, height = struct.unpack(">II", png[16:24])
    if width < 1 or height < 1:
        raise ValueError("PNG has invalid dimensions")
    ico_w = 0 if width >= 256 else width
    ico_h = 0 if height >= 256 else height
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack(
        "<BBBBHHII",
        ico_w,
        ico_h,
        0,
        0,
        1,
        32,
        len(png),
        6 + 16,
    )
    return header + entry + png


def windows_ico_for_png(png_path: Path) -> Path:
    """Write dist/icons/<stem>.ico so Nuitka can use --windows-icon-from-ico."""
    if not png_path.is_file():
        raise FileNotFoundError(f"Missing icon: {png_path}")
    ico_path = DIST / "icons" / f"{png_path.stem}.ico"
    ico_path.parent.mkdir(parents=True, exist_ok=True)
    ico_path.write_bytes(png_bytes_to_ico(png_path.read_bytes()))
    return ico_path


def _build_one(name: str, mode: str) -> int:
    spec = TARGETS[name]
    entry = spec["entry"]
    if not entry.is_file():
        print(f"Missing entry point: {entry}", file=sys.stderr)
        return 1
    icon_png = spec["icon"]
    if not icon_png.is_file():
        print(f"Missing icon: {icon_png}", file=sys.stderr)
        return 1
    DIST.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        "-m",
        "nuitka",
        f"--mode={mode}",
        "--assume-yes-for-downloads",
        f"--output-dir={DIST}",
        f"--output-filename={spec['filename']}",
        f"--windows-console-mode={spec['console']}",
    ]
    if os.name == "nt":
        cmd.append("--msvc=latest")
        ico = windows_ico_for_png(icon_png)
        cmd.append(f"--windows-icon-from-ico={ico}")
        splash = spec.get("splash")
        if mode == "onefile" and splash and Path(splash).is_file():
            cmd.append(f"--onefile-windows-splash-screen-image={splash}")
    else:
        cmd.append(f"--linux-app-icon={icon_png}")
    for plugin in spec["plugins"]:
        cmd.append(f"--enable-plugin={plugin}")
    for package in spec["include_packages"]:
        cmd.append(f"--include-package={package}")
    for module in spec.get("include_modules") or []:
        cmd.append(f"--include-module={module}")
    for skip in spec["nofollow"]:
        cmd.append(f"--nofollow-import-to={skip}")
    cmd.append(str(entry))
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    print("Running:", " ".join(cmd), file=sys.stderr)
    completed = subprocess.run(cmd, cwd=ROOT, env=env, check=False)
    if completed.returncode != 0:
        return completed.returncode
    exe = DIST / spec["filename"]
    if mode == "standalone":
        nested = DIST / f"{entry.stem}.dist" / spec["filename"]
        if nested.is_file() and not exe.is_file():
            shutil.copy2(nested, exe)
    if exe.is_file():
        print(f"Built {exe}", file=sys.stderr)
        return 0
    print(f"Nuitka finished but {spec['filename']} was not found under dist/.", file=sys.stderr)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Package AI Remote Connections with Nuitka.")
    parser.add_argument("--mode", choices=("onefile", "standalone"), default="onefile")
    parser.add_argument(
        "--target",
        choices=("all", "mcp", "credentials"),
        default="all",
        help="mcp = stdio server exe; credentials = GUI exe; all = both (default).",
    )
    args = parser.parse_args()
    names = ["mcp", "credentials"] if args.target == "all" else [args.target]
    for name in names:
        code = _build_one(name, args.mode)
        if code != 0:
            return code
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
