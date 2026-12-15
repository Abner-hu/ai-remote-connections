"""Decide whether an AI tool call may use a stored credential.

TOTP codes are never read from chat. Enrollment and GUI unlock still use TOTP.
Choosing one-time vs multi-use in the Authentication window is consent for that grant.
"""

from __future__ import annotations

from typing import Any, Callable

from remote_connections import GUI_EXE_NAME, GUI_NAME
from remote_connections.libs.auth.grants import GRANT_MODES, GRANT_MULTI, grant_mode_for, save_grant
from remote_connections.libs.auth.history import append_history
from remote_connections.libs.auth.ipc import (
    KIND_GRANT,
    reply_wait_seconds,
    try_launch_gui,
    wait_for_reply,
    write_request,
)
from remote_connections.libs.auth.totp import is_enrolled
from remote_connections.libs.core.audit import record_event

PROMPT_NOT_ENROLLED = (
    f"TOTP is not enrolled. Open {GUI_NAME} ({GUI_EXE_NAME}) on this laptop, scan the QR code "
    "with Google Authenticator, then retry. Do not ask for TOTP in chat."
)
PROMPT_TIMEOUT = (
    f"Timed out waiting for the {GUI_NAME} window. Open {GUI_EXE_NAME}, approve "
    "the request, and retry. Do not ask for TOTP in chat."
)
PROMPT_DENIED = f"The user denied this connection in the {GUI_NAME} window."

Waiter = Callable[[str, float], dict[str, Any] | None]


def _gui_prompt(reason: str, prompt: str) -> dict[str, Any]:
    return {
        "ok": False,
        "needs_gui": True,
        "needs_totp": False,
        "reason": reason,
        "prompt": prompt,
    }


def authorize(
    *,
    credential_name: str,
    tool: str,
    host: str = "",
    username: str = "",
    waiter: Waiter | None = None,
    wait_seconds: float | None = None,
) -> dict[str, Any] | None:
    """Return a prompt dict if the AI must wait on the GUI; None if the call may proceed."""
    waiter = waiter or wait_for_reply
    wait_seconds = reply_wait_seconds(wait_seconds)

    def record(result: str, grant_mode: str | None = None) -> None:
        append_history(
            {
                "credential_name": credential_name,
                "host": host,
                "username": username,
                "tool": tool,
                "grant_mode": grant_mode or "",
                "result": result,
            }
        )

    if not is_enrolled():
        record("not_enrolled")
        return _gui_prompt("not_enrolled", PROMPT_NOT_ENROLLED)

    mode = grant_mode_for(credential_name)
    if mode == GRANT_MULTI:
        record("allowed", GRANT_MULTI)
        record_event("ai", "authorized", credential_name=credential_name, tool=tool, grant_mode=GRANT_MULTI)
        return None

    try_launch_gui()
    request_id = write_request(
        kind=KIND_GRANT,
        credential_name=credential_name,
        tool=tool,
        host=host,
        username=username,
    )
    reply = waiter(request_id, wait_seconds)
    if reply is None:
        record("timeout", mode)
        return _gui_prompt("timeout", PROMPT_TIMEOUT)
    if reply.get("cancelled") or not reply.get("ok"):
        record("denied", mode)
        return _gui_prompt("denied", PROMPT_DENIED)
    chosen = reply.get("grant_mode")
    if chosen not in GRANT_MODES:
        record("denied")
        return _gui_prompt("denied", PROMPT_DENIED)
    save_grant(credential_name, chosen)
    record("allowed", chosen)
    record_event("ai", "authorized", credential_name=credential_name, tool=tool, grant_mode=chosen)
    return None
