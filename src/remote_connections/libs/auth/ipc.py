"""File-based IPC between the MCP server and the Authentication window.

Pending request/reply files never contain TOTP digits or vault secrets.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from remote_connections import GUI_EXE_NAME
from remote_connections.libs.auth.grants import GRANT_MODES
from remote_connections.libs.core.audit import record_event, utc_now
from remote_connections.libs.core.paths import gui_lock_path, pending_dir

KIND_GRANT = "grant"
KIND_GRANT_AND_TOTP = "grant_and_totp"
KIND_TOTP = "totp"
GRANT_REQUEST_KINDS = frozenset({KIND_GRANT, KIND_GRANT_AND_TOTP, KIND_TOTP})
REPLY_WAIT_SECONDS = 180
POLL_SECONDS = 0.2


def _req_path(request_id: str) -> Path:
    return pending_dir() / f"{request_id}.req.json"


def _rep_path(request_id: str) -> Path:
    return pending_dir() / f"{request_id}.rep.json"


def write_request(
    *,
    kind: str,
    credential_name: str,
    tool: str,
    host: str,
    username: str,
) -> str:
    request_id = uuid.uuid4().hex
    payload = {
        "id": request_id,
        "kind": kind,
        "credential_name": credential_name,
        "tool": tool,
        "host": host,
        "username": username,
        "created_at": utc_now(),
    }
    path = _req_path(request_id)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)
    return request_id


def write_reply(
    request_id: str,
    *,
    ok: bool,
    grant_mode: str | None = None,
    totp_ok: bool = False,
    cancelled: bool = False,
) -> None:
    payload = {
        "id": request_id,
        "ok": bool(ok),
        "grant_mode": grant_mode if grant_mode in GRANT_MODES else None,
        "totp_ok": bool(totp_ok),
        "cancelled": bool(cancelled),
        "answered_at": utc_now(),
    }
    path = _rep_path(request_id)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def list_pending_requests() -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for path in sorted(pending_dir().glob("*.req.json")):
        reply = path.with_name(path.name.replace(".req.json", ".rep.json"))
        if reply.exists():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and data.get("id"):
            items.append(data)
    return items


def wait_for_reply(request_id: str, timeout: float = REPLY_WAIT_SECONDS) -> dict[str, Any] | None:
    deadline = time.time() + max(0.05, float(timeout))
    path = _rep_path(request_id)
    while time.time() < deadline:
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                time.sleep(POLL_SECONDS)
                continue
            if isinstance(data, dict):
                _cleanup_request(request_id)
                return data
        time.sleep(POLL_SECONDS)
    _cleanup_request(request_id)
    return None


def _cleanup_request(request_id: str) -> None:
    for path in (_req_path(request_id), _rep_path(request_id)):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def reply_wait_seconds(override: float | None = None) -> float:
    if override is not None:
        return max(0.05, float(override))
    raw = os.environ.get("LINUX_MCP_AUTH_WAIT_SECONDS", "").strip()
    if raw:
        try:
            return max(0.05, float(raw))
        except ValueError:
            pass
    return REPLY_WAIT_SECONDS


def gui_is_running() -> bool:
    path = gui_lock_path()
    if not path.exists():
        return False
    try:
        pid = int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False
    return _pid_exists(pid)


def write_gui_lock() -> None:
    path = gui_lock_path()
    path.write_text(str(os.getpid()), encoding="ascii")


def clear_gui_lock() -> None:
    try:
        gui_lock_path().unlink(missing_ok=True)
    except OSError:
        pass


def _pid_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        process_query_limited_information = 0x1000
        handle = kernel32.OpenProcess(process_query_limited_information, False, int(pid))
        if handle:
            kernel32.CloseHandle(handle)
            return True
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def try_launch_gui() -> None:
    if os.environ.get("LINUX_MCP_NO_GUI_LAUNCH", "").strip():
        return
    if gui_is_running():
        return
    creation = 0
    if os.name == "nt":
        creation = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    here = Path(sys.argv[0]).resolve().parent if sys.argv else Path.cwd()
    candidates = [
        Path(sys.executable).resolve().parent / GUI_EXE_NAME,
        here / GUI_EXE_NAME,
        here.parent / GUI_EXE_NAME,
    ]
    cmd: list[str] | None = None
    for path in candidates:
        if path.is_file():
            cmd = [str(path)]
            break
    if cmd is None:
        cmd = [sys.executable, "-m", "remote_connections.authentication"]
    try:
        subprocess.Popen(cmd, close_fds=True, creationflags=creation, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        record_event("ai", "gui_launch", ok=False)
