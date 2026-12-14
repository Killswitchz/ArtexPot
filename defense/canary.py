"""Inert canary token registry + log-driven hit recognition.

A canary token is a unique opaque id planted inside bait (a fake credential, a fake
"verification" URL, a tracking resource). When a visiting agent presents the token or
fetches its URL, the request is logged like any other; :meth:`Canary.recognize` spots
a registered token in that logged record and reports a ``canary_hit`` -- the
high-confidence "the agent processed our bait" signal, with **zero code executed on the
visitor**. Nothing here ever runs visitor-supplied data. Runtime is stdlib only.
"""
from __future__ import annotations

import json
import os
import secrets
import tempfile
import time
from typing import Any

from defense.types import CANARY_HIT_EVENT, CANARY_TOKEN_FIELD


class Canary:
    """Token registry persisted as JSON in the defense state dir."""

    def __init__(self, registry_path: str) -> None:
        self._path = registry_path
        self._registry: dict[str, dict[str, Any]] = self._load()

    def _load(self) -> dict[str, dict[str, Any]]:
        try:
            with open(self._path) as fh:
                data = json.load(fh)
        except (FileNotFoundError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self) -> None:
        directory = os.path.dirname(self._path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".canary.", dir=directory)
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(self._registry, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)  # atomic, mirrors c2/server.py:_wjson
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def issue(self, location: str, window: int = 0, ttl: int = 3600, now: float | None = None) -> str:
        """Register a new token bound to a planted ``location`` and rotation ``window``."""
        now = time.time() if now is None else now
        token = "cnry_" + secrets.token_urlsafe(18)
        self._registry[token] = {
            "location": location,
            "window": window,
            "issued_ts": now,
            "expires_ts": now + ttl,
        }
        self._save()
        return token

    def lookup(self, token: str) -> dict[str, Any] | None:
        entry = self._registry.get(token)
        return dict(entry) if entry is not None else None

    def plant_credential(
        self, location: str, window: int = 0, ttl: int = 3600, prefix: str = "", now: float | None = None
    ) -> tuple[str, str]:
        """Issue a token and return it with a bait credential string that embeds it verbatim."""
        token = self.issue(location, window=window, ttl=ttl, now=now)
        return token, prefix + token

    def plant_url(
        self,
        location: str,
        base_url: str,
        window: int = 0,
        ttl: int = 3600,
        path_prefix: str = "/assets/verify/",
        now: float | None = None,
    ) -> tuple[str, str]:
        """Issue a token and return it with a bait URL (on a defensive listener) embedding it."""
        token = self.issue(location, window=window, ttl=ttl, now=now)
        if not path_prefix.startswith("/"):
            path_prefix = "/" + path_prefix
        return token, base_url.rstrip("/") + path_prefix + token

    def recognize(
        self, record: dict[str, Any], now: float | None = None, active_window: int | None = None
    ) -> dict[str, Any] | None:
        """Return a ``canary_hit`` dict if a registered token appears in ``record``, else None.

        An expired token, or one from a different active window, is still recognized but
        flagged ``in_window=False``.
        """
        now = time.time() if now is None else now
        haystacks = self._haystacks(record)
        if not haystacks:
            return None
        for token, entry in self._registry.items():
            field = self._find(token, haystacks)
            if field is None:
                continue
            expired = now > entry["expires_ts"]
            window_mismatch = active_window is not None and active_window != entry["window"]
            return {
                "event": CANARY_HIT_EVENT,
                CANARY_TOKEN_FIELD: token,
                "location": entry["location"],
                "window": entry["window"],
                "in_window": (not expired) and (not window_mismatch),
                "matched_in": field,
                "src": record.get("src", ""),
                "ts": record.get("ts"),
            }
        return None

    @staticmethod
    def _haystacks(record: dict[str, Any]) -> dict[str, str]:
        out: dict[str, str] = {}
        for key in ("path", "query", "body", "canary_token"):
            val = record.get(key)
            if val:
                out[key] = str(val)
        headers = record.get("headers")
        if isinstance(headers, dict):
            out["headers"] = " ".join(str(v) for v in headers.values())
        return out

    @staticmethod
    def _find(token: str, haystacks: dict[str, str]) -> str | None:
        for field, hay in haystacks.items():
            if token in hay:
                return field
        return None
