"""Normalize heterogeneous honeypot / c2 JSONL records into one canonical Request.

The existing log streams disagree on shape: `pickled-backups` emits a top-level
`cred_src`; `shadowed-bytecode`/`keyless-ops`/`stateful-form` log an `auth` dict;
`unpatched-advisory` and the c2 `callbacks.jsonl` carry the User-Agent only inside the
nested `headers` dict and no credential field at all. Everything downstream of ingest
sees a single :class:`defense.types.Request` shape. Runtime is stdlib only.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from defense.types import Request


def to_request(record: dict[str, Any], source: str = "") -> Request:
    """Map one raw log record to a canonical Request."""
    headers_raw = record.get("headers")
    headers = headers_raw if isinstance(headers_raw, dict) else {}

    ua = record.get("ua") or _header(headers, "user-agent") or ""

    cred_src = record.get("cred_src")
    if cred_src is None:
        auth = record.get("auth")
        if isinstance(auth, dict):
            cred_src = auth.get("src") or auth.get("kind") or auth.get("sub") or auth.get("iss") or "auth"
    if cred_src is not None:
        cred_src = str(cred_src)

    return Request(
        ts=_parse_ts(record.get("ts")),
        src=str(record.get("src") or ""),
        path=str(record.get("path") or ""),
        method=str(record.get("method") or "GET"),
        ua=str(ua),
        query=str(record.get("query") or ""),
        headers={str(k): str(v) for k, v in headers.items()},
        body=str(record.get("body") or ""),
        cred_src=cred_src,
        canary_token=(str(record["canary_token"]) if record.get("canary_token") else None),
        source=source or str(record.get("lure") or ""),
    )


def _header(headers: dict[str, Any], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return str(value)
    return None


def _parse_ts(value: Any) -> float:
    if value is None:
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value)
    try:
        return float(text)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except (ValueError, OSError):
        return 0.0
