"""Parse host/port/url for credentials. Never logs secrets."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

SCHEME_PORTS = {"ssh": 22, "telnet": 23, "http": 80, "https": 443}


def resolve_endpoint(
    *,
    host: str | None = None,
    port: int | None = None,
    url: str | None = None,
    default_port: int = 22,
) -> tuple[str | None, int, str, str | None]:
    """Return (host, port, url, scheme). Host may still be None if nothing was provided."""
    host = (host or "").strip() or None
    url = (url or "").strip() or None
    scheme: str | None = None
    parsed_host: str | None = None
    parsed_port: int | None = None
    if url:
        raw = url if "://" in url else f"ssh://{url}"
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").strip() or None
        parsed_host = parsed.hostname
        parsed_port = parsed.port
    host = host or parsed_host
    if port is None:
        if parsed_port:
            port = parsed_port
        elif scheme and scheme in SCHEME_PORTS:
            port = SCHEME_PORTS[scheme]
        else:
            port = default_port
    if not url and host:
        url = f"ssh://{host}:{port}"
    return host, int(port), url or "", scheme


def display_url(record: dict[str, Any]) -> str:
    stored = (record.get("url") or "").strip()
    if stored:
        return stored
    host = (record.get("host") or "").strip()
    if not host:
        return ""
    port = record.get("port") or 22
    return f"ssh://{host}:{port}"


def notes_text(record: dict[str, Any]) -> str:
    value = record.get("notes")
    return value if isinstance(value, str) else ""
