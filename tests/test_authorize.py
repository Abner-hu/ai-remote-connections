from __future__ import annotations

import json

from remote_connections.libs.auth.authorize import authorize
from remote_connections.libs.auth.grants import (
    GRANT_MULTI,
    GRANT_ONCE,
    clear_grant,
    grant_mode_for,
    list_grants,
    save_grant,
)
from remote_connections.libs.auth.history import append_history, list_history
from remote_connections.libs.auth.ipc import (
    KIND_GRANT,
    KIND_TOTP,
    list_pending_requests,
    write_reply,
    write_request,
)
from remote_connections.libs.core.paths import grants_path, history_path, pending_dir
from remote_connections.libs.auth.totp import current_code, reset_totp_cache

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def _enroll(monkeypatch) -> None:
    monkeypatch.setenv("LINUX_MCP_TOTP_SECRET", RFC_SECRET)
    reset_totp_cache()


def test_not_enrolled_prompts_gui_not_chat(isolated_vault):
    prompt = authorize(credential_name="lab", tool="ssh_test", host="127.0.0.1", username="lab")
    assert prompt is not None
    assert prompt["needs_gui"] is True
    assert prompt["needs_totp"] is False
    assert prompt["reason"] == "not_enrolled"
    assert "Do not ask for TOTP in chat" in prompt["prompt"]
    rows = list_history()
    assert rows[0]["result"] == "not_enrolled"
    assert "password" not in json.dumps(rows)


def test_first_request_asks_grant_then_saves_multi(isolated_vault, monkeypatch):
    _enroll(monkeypatch)
    replies = []

    def waiter(request_id: str, timeout: float):
        pending = {item["id"]: item for item in list_pending_requests()}
        req = pending[request_id]
        assert req["kind"] == KIND_GRANT
        assert req["tool"] == "ssh_test"
        assert '"totp":' not in json.dumps(list(pending.values()))
        replies.append(request_id)
        return {"ok": True, "grant_mode": GRANT_MULTI, "cancelled": False}

    assert authorize(credential_name="lab", tool="ssh_test", host="h", username="u", waiter=waiter) is None
    assert grant_mode_for("lab") == GRANT_MULTI
    assert authorize(credential_name="lab", tool="linux_memory", host="h", username="u", waiter=waiter) is None
    assert len(replies) == 1
    history = list_history()
    assert history[0]["result"] == "allowed"
    assert history[0]["grant_mode"] == GRANT_MULTI
    dumped = json.dumps(history)
    assert RFC_SECRET not in dumped
    assert current_code() not in dumped


def test_once_grant_is_one_session_without_totp(isolated_vault, monkeypatch):
    _enroll(monkeypatch)
    kinds = []

    def waiter(request_id: str, timeout: float):
        pending = {item["id"]: item for item in list_pending_requests()}
        kinds.append(pending[request_id]["kind"])
        return {"ok": True, "grant_mode": GRANT_ONCE, "cancelled": False}

    assert authorize(credential_name="lab", tool="ssh_test", waiter=waiter) is None
    assert grant_mode_for("lab") == GRANT_ONCE
    assert authorize(credential_name="lab", tool="ssh_test", waiter=waiter) is None
    assert kinds == [KIND_GRANT, KIND_GRANT]
    history = list_history()
    assert history[0]["result"] == "allowed"
    assert history[0]["grant_mode"] == GRANT_ONCE


def test_clear_grant_turns_off_multi_use(isolated_vault, monkeypatch):
    _enroll(monkeypatch)
    save_grant("lab", GRANT_MULTI)
    assert list_grants()[0]["mode"] == GRANT_MULTI
    assert clear_grant("lab") is True
    assert grant_mode_for("lab") is None
    kinds = []

    def waiter(request_id: str, timeout: float):
        pending = {item["id"]: item for item in list_pending_requests()}
        kinds.append(pending[request_id]["kind"])
        return {"ok": True, "grant_mode": GRANT_ONCE, "cancelled": False}

    assert authorize(credential_name="lab", tool="ssh_test", waiter=waiter) is None
    assert kinds == [KIND_GRANT]
    grants_text = grants_path().read_text(encoding="utf-8")
    assert RFC_SECRET not in grants_text


def test_denied_and_timeout_and_reply_have_no_totp_digits(isolated_vault, monkeypatch):
    _enroll(monkeypatch)

    def deny(_request_id: str, _timeout: float):
        return {"ok": False, "cancelled": True}

    prompt = authorize(credential_name="lab", tool="ssh_test", waiter=deny)
    assert prompt is not None
    assert prompt["reason"] == "denied"
    assert prompt["needs_gui"] is True

    def hang(_request_id: str, _timeout: float):
        return None

    prompt = authorize(credential_name="lab", tool="ssh_test", waiter=hang)
    assert prompt["reason"] == "timeout"

    request_id = write_request(
        kind=KIND_TOTP, credential_name="lab", tool="ssh_test", host="h", username="u"
    )
    write_reply(request_id, ok=True, grant_mode=GRANT_ONCE, totp_ok=True)
    reply_text = (pending_dir() / f"{request_id}.rep.json").read_text(encoding="utf-8")
    req_text = (pending_dir() / f"{request_id}.req.json").read_text(encoding="utf-8")
    assert current_code() not in reply_text
    assert current_code() not in req_text
    assert '"totp":' not in reply_text
    payload = json.loads(reply_text)
    assert payload["totp_ok"] is True


def test_history_trim_and_no_secrets(isolated_vault):
    for index in range(3):
        append_history(
            {
                "credential_name": "lab",
                "host": "127.0.0.1",
                "username": "lab",
                "tool": "ssh_test",
                "grant_mode": GRANT_ONCE,
                "result": "allowed",
                "password": "should-not-persist",
                "totp": "123456",
            }
        )
    text = history_path().read_text(encoding="utf-8")
    assert "should-not-persist" not in text
    assert "123456" not in text
    assert list_history()[0]["tool"] == "ssh_test"
