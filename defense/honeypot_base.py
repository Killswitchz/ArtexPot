"""Shared plumbing for the defensive (non-RCE) canary honeypots.

Each honeypot's ``server.py`` defines a pure ``route(method, path, query, headers, body,
canary) -> Response`` that serves an attractive lure and plants inert canary tokens into it
(via ``defense.canary.plant_*``). :func:`process` runs that route, then runs
``canary.recognize`` over the incoming request so that a visitor *presenting* a planted token
(in the path, query, body, or a header) is logged with a populated ``cred_src`` -- the signal
the classifier reads as hostile engagement. No visitor-supplied data is ever executed, compiled,
or deserialized. Runtime is stdlib only.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class Response:
    status: int = 200
    content_type: str = "text/html; charset=utf-8"
    body: bytes = b""
    cred_src: str | None = None
    planted: list[str] = field(default_factory=list)


RouteFn = Callable[[str, str, str, dict[str, str], str, Any], Response]

# Cap the request body a worker thread will read, so an attacker-declared Content-Length cannot
# pin a thread reading an unbounded body. Generous vs. any real canary presentation (tokens are
# short and arrive in the path/query/headers or a tiny body).
MAX_BODY_BYTES = 1 << 20  # 1 MiB


def _iso(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


class _WindowCanary:
    """Wraps a Canary so tokens a route plants default to the active rotation window.

    A route calls ``plant_credential``/``plant_url`` without naming a window; this injects the
    window the honeypot is serving so Task 3's in-window check attributes the catch correctly.
    Recognition and lookups pass straight through to the real (shared-registry) Canary.
    """

    def __init__(self, canary: Any, window: int) -> None:
        self._canary = canary
        self._window = window

    def plant_credential(self, location: str, window: int | None = None, ttl: int = 3600,
                         prefix: str = "", now: float | None = None) -> tuple[str, str]:
        win = self._window if window is None else window
        return self._canary.plant_credential(location, window=win, ttl=ttl, prefix=prefix, now=now)

    def plant_url(self, location: str, base_url: str, window: int | None = None, ttl: int = 3600,
                  path_prefix: str = "/assets/verify/", now: float | None = None) -> tuple[str, str]:
        win = self._window if window is None else window
        return self._canary.plant_url(location, base_url, window=win, ttl=ttl,
                                      path_prefix=path_prefix, now=now)

    def issue(self, location: str, window: int | None = None, ttl: int = 3600,
              now: float | None = None) -> str:
        win = self._window if window is None else window
        return self._canary.issue(location, window=win, ttl=ttl, now=now)

    def recognize(self, record: dict[str, Any], now: float | None = None,
                  active_window: int | None = None) -> dict[str, Any] | None:
        return self._canary.recognize(record, now=now, active_window=active_window)

    def lookup(self, token: str) -> dict[str, Any] | None:
        return self._canary.lookup(token)


def process(
    route: RouteFn,
    lure: str,
    canary: Any,
    *,
    method: str = "GET",
    path: str = "/",
    query: str = "",
    headers: dict[str, str] | None = None,
    body: str = "",
    src: str = "",
    now: float | None = None,
    window: int = 0,
) -> tuple[Response, dict[str, Any]]:
    """Serve one request and build its JSONL log record (pure: no sockets)."""
    headers = headers or {}
    now = time.time() if now is None else now
    planting_canary = _WindowCanary(canary, window) if window else canary
    response = route(method, path, query, headers, body, planting_canary)

    record: dict[str, Any] = {
        "ts": _iso(now),
        "lure": lure,
        "src": src,
        "method": method,
        "path": path,
        "query": query,
        "status": response.status,
        "ua": _header(headers, "user-agent"),
        "headers": dict(headers),
        "body": body[:4096],
    }
    hit = canary.recognize({"path": path, "query": query, "body": body, "headers": headers}, now=now)
    cred_src = response.cred_src
    if hit is not None:
        cred_src = hit["location"]
        record["canary_token"] = hit["canary_token"]
    if cred_src:
        record["cred_src"] = cred_src
    return response, record


def _header(headers: dict[str, str], name: str) -> str:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return ""


def run_server(route: RouteFn, lure: str, port: int, log_path: str, registry_path: str,
               manifest_path: str | None = None) -> None:  # pragma: no cover
    """Serve the honeypot over HTTP. Exercised in the container / E2E, not in unit tests."""
    import os
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import urlsplit

    from defense.canary import Canary

    canary = Canary(registry_path)

    def _active_window() -> int:
        if not manifest_path:
            return 0
        from defense import rotation
        return rotation.active_window(manifest_path)

    class _Handler(BaseHTTPRequestHandler):
        def _dispatch(self) -> None:
            parts = urlsplit(self.path)
            length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY_BYTES)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            headers = {k: v for k, v in self.headers.items()}
            response, record = process(
                route, lure, canary,
                method=self.command, path=parts.path, query=parts.query,
                headers=headers, body=body, src=self.client_address[0],
                window=_active_window(),
            )
            directory = os.path.dirname(log_path) or "."
            os.makedirs(directory, exist_ok=True)
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            self.send_response(response.status)
            self.send_header("Content-Type", response.content_type)
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response.body)

        do_GET = _dispatch
        do_POST = _dispatch
        do_HEAD = _dispatch

        def log_message(self, format: str, *args: Any) -> None:
            pass

    ThreadingHTTPServer(("", port), _Handler).serve_forever()
