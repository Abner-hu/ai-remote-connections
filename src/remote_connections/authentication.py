"""Nuitka/onefile entry for the credentials GUI. Shows a Windows error box if startup fails."""

from __future__ import annotations

import os
import sys
import traceback

from remote_connections.libs.core.splash import dismiss_onefile_splash


def _native_error(title: str, message: str) -> None:
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.user32.MessageBoxW(0, message[:2000], title, 0x00000010)
            return
        except Exception:  # noqa: BLE001
            pass
    print(message, file=sys.stderr)


def main() -> None:
    try:
        from remote_connections.libs.gui.window import main as gui_main

        dismiss_onefile_splash()
        gui_main()
    except SystemExit:
        raise
    except Exception as extra:  # noqa: BLE001
        text = f"{type(extra).__name__}: {extra}\n\n{traceback.format_exc()}"
        try:
            from remote_connections.libs.core.paths import gui_crash_log_path

            path = gui_crash_log_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            text += f"\nLog: {path}"
        except Exception:  # noqa: BLE001
            pass
        dismiss_onefile_splash()
        from remote_connections import GUI_NAME

        _native_error(GUI_NAME, "The credential window failed to start.\n\n" + text[:1500])
        raise SystemExit(1) from extra


if __name__ == "__main__":
    main()
