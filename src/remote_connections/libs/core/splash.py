"""Nuitka onefile splash handling for the Authentication window."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def dismiss_onefile_splash() -> None:
    """Close Nuitka's onefile splash so it does not stay over the Qt window.

    Nuitka keeps the splash until this temp file is deleted. Safe to call more
    than once and when not running as a onefile build.
    """
    raw = os.environ.get("NUITKA_ONEFILE_PARENT", "").strip()
    if not raw:
        return
    try:
        parent = int(raw)
    except ValueError:
        return
    path = Path(tempfile.gettempdir()) / f"onefile_{parent}_splash_feedback.tmp"
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
