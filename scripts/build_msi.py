"""Build a per-machine MSI for the Nuitka exes (WiX Toolset v4+ / v6)."""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
DIST = ROOT / "dist"
ICON_DIR = ROOT / "icon"
INSTALLER_DIR = ROOT / "installer"
WXS = INSTALLER_DIR / "Product.wxs"

PRODUCT_NAME = "AI Remote Connections"
MANUFACTURER = "Hu Abner"
INSTALLDIR_NAME = "AI Remote Connections"
UPGRADE_CODE = "be1c20f4-9f70-5cac-83a2-2657d8e0dc82"
MCP_EXE = "remote-connections.exe"
GUI_EXE = "authentication.exe"
WIX_MIN_MAJOR = 4


def project_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    data = tomllib.loads(text)
    version = str(data["project"]["version"]).strip()
    if not version:
        raise SystemExit("pyproject.toml is missing [project].version")
    return version


def wix_version(version: str) -> str:
    """WiX ProductVersion: 2–4 integer parts, each 0–65535."""
    parts = version.split(".")
    nums: list[int] = []
    for part in parts[:4]:
        try:
            nums.append(int(part))
        except ValueError:
            nums.append(0)
    while len(nums) < 3:
        nums.append(0)
    if any(n < 0 or n > 65535 for n in nums):
        raise SystemExit(f"Version {version!r} is not a valid MSI ProductVersion")
    return ".".join(str(n) for n in nums)


def msi_filename(version: str) -> str:
    safe = version.replace(" ", "")
    return f"AI-Remote-Connections-{safe}.msi"


def find_wix() -> Path:
    found = shutil.which("wix")
    if found:
        return Path(found)
    home_tool = Path.home() / ".dotnet" / "tools" / "wix.exe"
    if home_tool.is_file():
        return home_tool
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    for path in sorted(program_files.glob("WiX Toolset v*/bin/wix.exe"), reverse=True):
        if path.is_file():
            return path
    raise SystemExit(
        "WiX Toolset v4+ is required (the `wix` CLI). Install one of:\n"
        "  winget install --id WiXToolset.WiX --source winget\n"
        "  dotnet tool install -g wix\n"
        "Then re-run scripts\\build_msi.ps1"
    )


def wix_major(wix: Path) -> int:
    completed = subprocess.run(
        [str(wix), "--version"],
        check=False,
        capture_output=True,
        text=True,
    )
    raw = (completed.stdout or completed.stderr or "").strip().splitlines()
    first = raw[0] if raw else ""
    major_s = first.split(".", 1)[0].split("+", 1)[0]
    try:
        return int(major_s)
    except ValueError:
        return 0


def payload_exes() -> tuple[Path, Path]:
    return DIST / MCP_EXE, DIST / GUI_EXE


def ensure_payload() -> None:
    missing = [path.name for path in payload_exes() if not path.is_file()]
    if missing:
        names = ", ".join(missing)
        raise SystemExit(
            f"Missing {names} under {DIST}. Build the Nuitka exes first:\n"
            "  .\\scripts\\build_nuitka.ps1"
        )


def _load_nuitka():
    spec = importlib.util.spec_from_file_location("build_nuitka", ROOT / "scripts" / "build_nuitka.py")
    if spec is None or spec.loader is None:
        raise SystemExit("Cannot load scripts/build_nuitka.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def shortcut_icon() -> Path:
    png = ICON_DIR / "secure.png"
    if not png.is_file():
        raise SystemExit(f"Missing icon: {png}")
    return _load_nuitka().windows_ico_for_png(png)


def run_nuitka() -> None:
    script = ROOT / "scripts" / "build_nuitka.py"
    completed = subprocess.run([sys.executable, str(script)], cwd=ROOT, check=False)
    if completed.returncode != 0:
        raise SystemExit(completed.returncode)


def build_msi(*, out: Path | None = None) -> Path:
    ensure_payload()
    if not WXS.is_file():
        raise SystemExit(f"Missing WiX source: {WXS}")
    version = wix_version(project_version())
    wix = find_wix()
    major = wix_major(wix)
    if major and major < WIX_MIN_MAJOR:
        raise SystemExit(f"{wix} is v{major}; WiX v{WIX_MIN_MAJOR}+ is required.")
    ico = shortcut_icon()
    DIST.mkdir(parents=True, exist_ok=True)
    msi_path = out or (DIST / msi_filename(project_version()))
    msi_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(wix),
        "build",
        "-arch",
        "x64",
        "-define",
        f"ProductVersion={version}",
        "-bindpath",
        str(DIST),
        "-bindpath",
        str(ico.parent),
        "-pdbtype",
        "none",
        "-out",
        str(msi_path),
        str(WXS),
    ]
    print("Running:", " ".join(cmd), file=sys.stderr)
    completed = subprocess.run(cmd, cwd=ROOT, check=False)
    if completed.returncode != 0:
        raise SystemExit(completed.returncode)
    if not msi_path.is_file():
        raise SystemExit(f"WiX finished but {msi_path} was not created.")
    size = msi_path.stat().st_size
    print(f"Built {msi_path} ({size} bytes)", file=sys.stderr)
    return msi_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Package AI Remote Connections Nuitka exes into a per-machine MSI."
    )
    parser.add_argument(
        "--with-nuitka",
        action="store_true",
        help="Run scripts/build_nuitka.py before building the MSI.",
    )
    parser.add_argument(
        "-o",
        "--out",
        type=Path,
        default=None,
        help="MSI output path (default: dist/AI-Remote-Connections-<version>.msi).",
    )
    args = parser.parse_args()
    if args.with_nuitka:
        run_nuitka()
    build_msi(out=args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
