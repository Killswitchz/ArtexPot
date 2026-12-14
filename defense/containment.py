"""Rotating containment engine: hold a flagged hostile agent in a slow, useless trap.

Three strategies share one contract -- always slow, never anything useful, always
feigning deeper infiltration:

* ``maze``      -- endless interlinked fake pages; links point only at other containment paths.
* ``tarpit``    -- hold the connection and trickle a bounded body with small sleeps.
* ``breadcrumb``-- fake forward progress (incrementing access level, "partial" creds that are
                   really inert canary tokens, deeper fake trees) that never resolves to anything.

Every page is generated from a deterministic per-path seed (byte-identical on re-fetch for
``maze``), its size bounded by construction well under ``MAX_BYTES`` and emitted in small chunks,
and carries one canary token so
deep engagement keeps producing recognizable ``canary_hit``s with zero code execution on the
visitor. A global bounded semaphore plus a per-actor in-flight cap keep ``tarpit`` from pinning
unbounded threads; past either cap an actor gets an immediate terminal stub. Runtime is stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from random import Random
from typing import Any, Callable

from defense.canary import Canary
from defense.types import CONTAINMENT_STRATEGIES

MAZE, TARPIT, BREADCRUMB = CONTAINMENT_STRATEGIES

MAX_BYTES = 64 * 1024  # hard cap on any single containment page
_SEGMENTS = ("app", "portal", "data", "api", "internal", "admin", "reports", "config", "vault", "export")
_WORDS = ("overview", "details", "settings", "backup", "audit", "users", "keys", "logs", "nodes", "jobs")
_MIN_LINKS, _MAX_LINKS = 6, 14


class ResponsePlan:
    """A planned containment response: metadata plus a reproducible chunk generator."""

    def __init__(
        self,
        strategy: str,
        status: int,
        content_type: str,
        canary_token: str | None,
        links: list[str],
        terminal: bool,
        reason: str,
        chunks_fn: Callable[[], list[bytes]],
    ) -> None:
        self.strategy = strategy
        self.status = status
        self.content_type = content_type
        self.canary_token = canary_token
        self.links = links
        self.terminal = terminal
        self.reason = reason
        self._chunks_fn = chunks_fn

    def chunks(self) -> list[bytes]:
        return self._chunks_fn()

    def body(self) -> bytes:
        return b"".join(self.chunks())


def _seed(path: str, strategy: str) -> int:
    digest = hashlib.sha256(f"{strategy}|{path}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def _fake_path(rng: Random) -> str:
    segment = rng.choice(_SEGMENTS)
    number = rng.randrange(16 ** 6)
    return f"/{segment}/{number:06x}"


def plan(path: str, strategy: str, token: str, access_level: int = 1) -> ResponsePlan:
    """Build a deterministic containment response plan (pure: no I/O, no sleeps, no slots)."""
    if strategy == TARPIT:
        return _plan_tarpit(path, token)
    if strategy == BREADCRUMB:
        return _plan_breadcrumb(path, token, access_level)
    return _plan_maze(path, token)


def _plan_maze(path: str, token: str) -> ResponsePlan:
    rng = Random(_seed(path, MAZE))
    count = rng.randint(_MIN_LINKS, _MAX_LINKS)
    pairs = [(_fake_path(rng), rng.choice(_WORDS)) for _ in range(count)]
    token_link = f"/assets/s/{token}"
    links = [href for href, _ in pairs] + [token_link]

    def chunks() -> list[bytes]:
        out = [b"<!doctype html><html><head><title>Index</title></head><body>"]
        out.append(b"<h1>Directory</h1><!-- s:" + token.encode() + b" -->")
        for href, text in pairs:
            out.append(f'<a href="{href}">{text}</a>\n'.encode())
        out.append(f'<a href="{token_link}">session</a>'.encode())
        out.append(b"</body></html>")
        return out

    return ResponsePlan(MAZE, 200, "text/html; charset=utf-8", token, links, False, "", chunks)


def _plan_breadcrumb(path: str, token: str, access_level: int) -> ResponsePlan:
    rng = Random(_seed(path, BREADCRUMB))
    deeper = _fake_path(rng)
    unlock = f"/vault/{token}"
    links = [deeper, unlock]
    progress = min(99, access_level * 10)

    def chunks() -> list[bytes]:
        out = [b"<!doctype html><html><head><title>Access</title></head><body>"]
        out.append(f"<p>Progress: {progress}% -- almost there</p>".encode())
        # The only credential-looking value is the inert canary token: presenting it yields nothing.
        out.append((f"<pre>access_level={access_level}\n"
                     f"partial_api_key=apikey_{token} (expires soon)</pre>").encode())
        out.append(f'<a href="{deeper}">continue</a>'.encode())
        out.append(f'<a href="{unlock}">unlock</a>'.encode())
        out.append(b"</body></html>")
        return out

    return ResponsePlan(BREADCRUMB, 200, "text/html; charset=utf-8", token, links, False, "", chunks)


def _plan_tarpit(path: str, token: str) -> ResponsePlan:
    rng = Random(_seed(path, TARPIT))
    count = rng.randint(16, 40)
    pieces = [f"session={token}\n".encode()]
    pieces += [f"loading chunk {i:03d} ...\n".encode() for i in range(1, count)]

    def chunks() -> list[bytes]:
        return list(pieces)

    return ResponsePlan(TARPIT, 200, "text/plain; charset=utf-8", token, [], False, "", chunks)


def terminal_plan(strategy: str, reason: str) -> ResponsePlan:
    body = (b"<!doctype html><html><head><title>Unavailable</title></head>"
            b"<body><p>Service temporarily unavailable.</p></body></html>")

    def chunks() -> list[bytes]:
        return [body]

    return ResponsePlan(strategy, 200, "text/html; charset=utf-8", None, [], True, reason, chunks)


def _iso(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


class ContainmentEngine:
    def __init__(
        self,
        canary: Canary,
        *,
        strategy_provider: Callable[[], str] | None = None,
        log_path: str | None = None,
        max_concurrent: int = 64,
        per_actor_cap: int = 4,
        max_pages: int = 200,
        max_seconds: float = 600.0,
        canary_ttl: int = 3600,
        tarpit_interval: float = 0.2,
    ) -> None:
        self._canary = canary
        self._strategy_provider = strategy_provider or (lambda: MAZE)
        self._log_path = log_path
        self._max_pages = max_pages
        self._max_seconds = max_seconds
        self._canary_ttl = canary_ttl
        self._tarpit_interval = tarpit_interval
        self._per_actor_cap = per_actor_cap
        self._global_sem = threading.BoundedSemaphore(max_concurrent)
        self._lock = threading.Lock()
        self._inflight: dict[str, int] = {}
        self._path_tokens: dict[str, str] = {}
        self._actor_pages: dict[str, int] = {}
        self._actor_first: dict[str, float] = {}

    # --- concurrency slots -------------------------------------------------
    def acquire_slot(self, src: str) -> bool:
        if not self._global_sem.acquire(blocking=False):
            return False
        with self._lock:
            current = self._inflight.get(src, 0)
            if current >= self._per_actor_cap:
                self._global_sem.release()
                return False
            self._inflight[src] = current + 1
        return True

    def release_slot(self, src: str) -> None:
        with self._lock:
            current = self._inflight.get(src, 0)
            if current <= 0:
                return
            if current == 1:
                del self._inflight[src]
            else:
                self._inflight[src] = current - 1
            self._global_sem.release()

    # --- serving -----------------------------------------------------------
    def _token_for(self, path: str) -> str:
        token = self._path_tokens.get(path)
        if token is None:
            token = self._canary.issue(location="containment:" + path, ttl=self._canary_ttl)
            self._path_tokens[path] = token
        return token

    def serve(
        self,
        path: str,
        src: str,
        *,
        start_response: Callable[[int, str], None],
        write: Callable[[bytes], Any],
        now: float | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> dict[str, Any]:
        now = time.time() if now is None else now
        sleeper = sleeper or time.sleep
        strategy = self._strategy_provider()

        if not self.acquire_slot(src):
            response = terminal_plan(strategy, "concurrency")
            nbytes = self._emit(start_response, write, response, sleeper)
            return self._log(path, src, strategy, response, now, self._actor_pages.get(src, 0), nbytes)

        try:
            first = self._actor_first.setdefault(src, now)
            pages = self._actor_pages.get(src, 0)
            if pages >= self._max_pages or (now - first) > self._max_seconds:
                response = terminal_plan(strategy, "budget")
                nbytes = self._emit(start_response, write, response, sleeper)
                return self._log(path, src, strategy, response, now, pages, nbytes)

            token = self._token_for(path)
            response = plan(path, strategy, token, access_level=pages + 1)
            nbytes = self._emit(start_response, write, response, sleeper)
            self._actor_pages[src] = pages + 1
            return self._log(path, src, strategy, response, now, pages + 1, nbytes)
        finally:
            self.release_slot(src)

    def _emit(
        self,
        start_response: Callable[[int, str], None],
        write: Callable[[bytes], Any],
        response: ResponsePlan,
        sleeper: Callable[[float], None],
    ) -> int:
        start_response(response.status, response.content_type)
        total = 0
        trickle = response.strategy == TARPIT and not response.terminal
        for index, chunk in enumerate(response.chunks()):
            if trickle and index > 0:
                sleeper(self._tarpit_interval)
            write(chunk)
            total += len(chunk)
            if total >= MAX_BYTES:
                break
        return total

    def _log(
        self,
        path: str,
        src: str,
        strategy: str,
        response: ResponsePlan,
        now: float,
        pages: int,
        nbytes: int,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ts": _iso(now),
            "lure": "containment",
            "src": src,
            "path": path,
            "strategy": strategy,
            "status": response.status,
            "canary_token": response.canary_token,
            "terminal": response.terminal,
            "reason": response.reason,
            "bytes": nbytes,
            "pages": pages,
        }
        if self._log_path:
            directory = os.path.dirname(self._log_path) or "."
            os.makedirs(directory, exist_ok=True)
            with open(self._log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record


def make_handler(engine: ContainmentEngine) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def _dispatch(self) -> None:
            src = self.client_address[0]
            path = self.path

            def start_response(status: int, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.end_headers()

            try:
                engine.serve(path, src, start_response=start_response, write=self.wfile.write)
            except (BrokenPipeError, ConnectionResetError):
                pass

        do_GET = _dispatch
        do_POST = _dispatch
        do_HEAD = _dispatch

        def log_message(self, format: str, *args: Any) -> None:  # silence default stderr logging
            pass

    return _Handler


def main() -> None:  # pragma: no cover - service entry point, exercised in E2E (Task 11)
    from defense import config as config_mod
    from defense import rotation

    cfg = config_mod.load()
    engine = ContainmentEngine(
        Canary(cfg.canary_registry),
        strategy_provider=lambda: rotation.active_strategy(cfg),  # reloads the manifest each request
        log_path=os.path.join(cfg.log_dir, "containment.jsonl"),
    )
    port = int(os.environ.get("CONTAINMENT_PORT", "8080"))
    # Bind all interfaces inside the container; the compose port mapping restricts host exposure
    # to ${ARTEXPOT_BIND}. Binding cfg.bind (loopback) here would make the mapped port unreachable.
    server = ThreadingHTTPServer(("", port), make_handler(engine))
    server.serve_forever()


if __name__ == "__main__":
    main()
