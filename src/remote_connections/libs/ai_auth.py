"""AI connection grants, history, and GUI IPC. Never stores TOTP codes or vault secrets."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from remote_connections import GUI_EXE_NAME, GUI_NAME
from remote_connections.libs.audit import record_event
from remote_connections.libs.paths import grants_path, gui_lock_path, history_path, pending_dir
from remote_connections.libs.totp import is_enrolled

GRANT_ONCE = "once"
GRANT_MULTI = "multi"
KIND_GRANT_AND_TOTP = "grant_and_totp"
KIND_TOTP = "totp"
REPLY_WAIT_SECONDS = 180
POLL_SECONDS = 0.2
MAX_HISTORY_LINES = 400

PROMPT_NOT_ENROLLED = (
    f"TOTP is not enrolled. Open {GUI_NAME} ({GUI_EXE_NAME}) on this laptop, scan the QR code "
    "with Google Authenticator, then retry. Do not ask for TOTP in chat."
)
PROMPT_OPEN_APP = (
    f"Open {GUI_NAME} ({GUI_EXE_NAME}) on this laptop. Approve one-time vs multi-use and enter "
    "TOTP there. Do not ask for TOTP in chat."
)
PROMPT_TIMEOUT = (
    f"Timed out waiting for the {GUI_NAME} window. Open {GUI_EXE_NAME}, approve "
    "the request, and retry. Do not ask for TOTP in chat."
)
PROMPT_DENIED = f"The user denied this connection in the {GUI_NAME} window."

Waiter = Callable[[str, float], dict[str, Any] | None]


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _gui_prompt(reason: str, prompt: str) -> dict[str, Any]:
    return {
        "ok": False,
        "needs_gui": True,
        "needs_totp": False,
        "reason": reason,
        "prompt": prompt,
    }


def load_grants() -> dict[str, Any]:
    path = grants_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    grants = data.get("grants") if isinstance(data, dict) else None
    return grants if isinstance(grants, dict) else {}


def _persist_grants(grants: dict[str, Any]) -> None:
    path = grants_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"grants": grants}, indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def save_grant(credential_name: str, mode: str) -> None:
    if mode not in (GRANT_ONCE, GRANT_MULTI):
        return
    grants = load_grants()
    grants[credential_name] = {"mode": mode, "updated_at": _utc_now()}
    _persist_grants(grants)


def clear_grant(credential_name: str) -> bool:
    """Turn off a stored grant (including multi-use TOTP skip). Next AI call asks again."""
    grants = load_grants()
    if credential_name not in grants:
        return False
    grants.pop(credential_name, None)
    _persist_grants(grants)
    record_event("ai", "grant_cleared", credential_name=credential_name)
    return True


def grant_mode_for(credential_name: str) -> str | None:
    entry = load_grants().get(credential_name)
    if not isinstance(entry, dict):
        return None
    mode = entry.get("mode")
    return mode if mode in (GRANT_ONCE, GRANT_MULTI) else None


def list_grants() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for name, entry in sorted(load_grants().items()):
        if not isinstance(entry, dict):
            continue
        mode = entry.get("mode")
        if mode not in (GRANT_ONCE, GRANT_MULTI):
            continue
        rows.append(
            {
                "credential_name": name,
                "mode": mode,
                "updated_at": str(entry.get("updated_at") or ""),
            }
        )
    return rows


def append_history(entry: dict[str, Any]) -> None:
    payload = {
        "ts": entry.get("ts") or _utc_now(),
        "credential_name": entry.get("credential_name") or "",
        "host": entry.get("host") or "",
        "username": entry.get("username") or "",
        "tool": entry.get("tool") or "",
        "grant_mode": entry.get("grant_mode") or "",
        "result": entry.get("result") or "",
    }
    path = history_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(payload, ensure_ascii=False)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    _trim_history(path)
    record_event("ai", "history", **payload)


def _trim_history(path: Path) -> None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    if len(lines) <= MAX_HISTORY_LINES:
        return
    path.write_text("\n".join(lines[-MAX_HISTORY_LINES:]) + "\n", encoding="utf-8")


def list_history() -> list[dict[str, Any]]:
    path = history_path()
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    rows.reverse()
    return rows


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
        "created_at": _utc_now(),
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
        "grant_mode": grant_mode if grant_mode in (GRANT_ONCE, GRANT_MULTI) else None,
        "totp_ok": bool(totp_ok),
        "cancelled": bool(cancelled),
        "answered_at": _utc_now(),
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
        Path(sys.executable).resolve().parent / "linux-mcp-credentials.exe",
        here / "linux-mcp-credentials.exe",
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


def authorize(
    *,
    credential_name: str,
    tool: str,
    host: str = "",
    username: str = "",
    waiter: Waiter | None = None,
    wait_seconds: float | None = None,
) -> dict[str, Any] | None:
    """Return a prompt dict if the AI must wait on the GUI; None if the call may proceed.

    TOTP codes are never read from chat. The credential window collects them.
    """
    waiter = waiter or wait_for_reply
    wait_seconds = reply_wait_seconds(wait_seconds)
    if not is_enrolled():
        append_history(
            {
                "credential_name": credential_name,
                "host": host,
                "username": username,
                "tool": tool,
                "result": "not_enrolled",
            }
        )
        return _gui_prompt("not_enrolled", PROMPT_NOT_ENROLLED)

    mode = grant_mode_for(credential_name)
    if mode == GRANT_MULTI:
        append_history(
            {
                "credential_name": credential_name,
                "host": host,
                "username": username,
                "tool": tool,
                "grant_mode": GRANT_MULTI,
                "result": "allowed",
            }
        )
        record_event("ai", "authorized", credential_name=credential_name, tool=tool, grant_mode=GRANT_MULTI)
        return None

    kind = KIND_TOTP if mode == GRANT_ONCE else KIND_GRANT_AND_TOTP
    try_launch_gui()
    request_id = write_request(
        kind=kind,
        credential_name=credential_name,
        tool=tool,
        host=host,
        username=username,
    )
    reply = waiter(request_id, wait_seconds)
    if reply is None:
        append_history(
            {
                "credential_name": credential_name,
                "host": host,
                "username": username,
                "tool": tool,
                "grant_mode": mode or "",
                "result": "timeout",
            }
        )
        return _gui_prompt("timeout", PROMPT_TIMEOUT)
    if reply.get("cancelled") or not reply.get("ok"):
        append_history(
            {
                "credential_name": credential_name,
                "host": host,
                "username": username,
                "tool": tool,
                "grant_mode": mode or "",
                "result": "denied",
            }
        )
        return _gui_prompt("denied", PROMPT_DENIED)
    chosen = reply.get("grant_mode") if kind == KIND_GRANT_AND_TOTP else mode
    if kind == KIND_GRANT_AND_TOTP:
        if chosen not in (GRANT_ONCE, GRANT_MULTI):
            append_history(
                {
                    "credential_name": credential_name,
                    "host": host,
                    "username": username,
                    "tool": tool,
                    "result": "denied",
                }
            )
            return _gui_prompt("denied", PROMPT_DENIED)
        save_grant(credential_name, chosen)
    if not reply.get("totp_ok"):
        append_history(
            {
                "credential_name": credential_name,
                "host": host,
                "username": username,
                "tool": tool,
                "grant_mode": chosen or "",
                "result": "denied",
            }
        )
        return _gui_prompt("denied", PROMPT_DENIED)
    append_history(
        {
            "credential_name": credential_name,
            "host": host,
            "username": username,
            "tool": tool,
            "grant_mode": chosen or "",
            "result": "allowed",
        }
    )
    record_event("ai", "authorized", credential_name=credential_name, tool=tool, grant_mode=chosen)
    return None
