"""Export the enforcement artifacts the operator's existing WAF/CDN/fail2ban consumes.

Two outputs: an append-only ``decisions.jsonl`` audit trail, and a ``blocklist.txt`` of
the currently-enforced IPs plus rendered per-enforcer formats. The blocklist's source of
truth is the decisions log itself -- the latest ``neutralized`` decision per source IP,
kept only while ``ts + ttl`` is still in the future -- so expired entries simply drop out
on the next rewrite. No network calls: this writes files only. Runtime is stdlib only.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from typing import Any, Callable

from defense.config import Config
from defense.types import Decision


class Feed:
    def __init__(self, config: Config, now: Callable[[], float] | None = None) -> None:
        self._decisions_path = config.decisions_path
        self._blocklist_path = config.blocklist_path
        self._feed_dir = config.feed_dir
        self._now = now or time.time

    # --- decisions audit trail --------------------------------------------
    def record_decision(self, decision: Decision) -> None:
        _ensure_dir(self._decisions_path)
        with open(self._decisions_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(decision.to_dict(), ensure_ascii=False) + "\n")

    # --- blocklist + rendered formats -------------------------------------
    def write_blocklist(self, actors: Any = None) -> list[dict[str, Any]]:  # noqa: ARG002
        """Rewrite blocklist.txt and every rendered format from the active entries.

        ``actors`` is accepted for the aggregator's injected-sink interface but ignored:
        the authoritative set is the decisions log, so TTL expiry is honored uniformly.
        """
        entries = self._active_entries()
        _atomic_write(self._blocklist_path, _render_blocklist_txt(entries))
        for fmt in ("fail2ban", "nginx", "cloudflare", "azure"):
            _atomic_write(os.path.join(self._feed_dir, _RENDER_FILES[fmt]), _render(fmt, entries))
        return entries

    def render(self, fmt: str, entries: list[dict[str, Any]] | None = None) -> str:
        if entries is None:
            entries = self._active_entries()
        return _render(fmt, entries)

    def active_entries(self) -> list[dict[str, Any]]:
        return self._active_entries()

    # --- internals ---------------------------------------------------------
    def _active_entries(self) -> list[dict[str, Any]]:
        now = self._now()
        latest: dict[str, Decision] = {}
        for decision in self._read_decisions():
            if decision.state == "neutralized":
                latest[decision.src] = decision  # append order -> last wins
        entries: list[dict[str, Any]] = []
        for src, decision in latest.items():
            expiry = decision.ts + decision.ttl
            if now < expiry:
                entries.append({
                    "ip": src,
                    "confidence": decision.confidence,
                    "ttl": int(expiry - now),
                    "expiry": expiry,
                    "cls": decision.cls,
                    "signals": list(decision.signals),
                })
        entries.sort(key=lambda e: e["ip"])
        return entries

    def _read_decisions(self) -> list[Decision]:
        try:
            with open(self._decisions_path, encoding="utf-8") as fh:
                lines = fh.readlines()
        except FileNotFoundError:
            return []
        decisions: list[Decision] = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                decisions.append(Decision.from_dict(json.loads(line)))
            except (ValueError, KeyError, TypeError):
                continue
        return decisions


_RENDER_FILES = {
    "fail2ban": "blocklist.fail2ban",
    "nginx": "blocklist.nginx.conf",
    "cloudflare": "blocklist.cloudflare.json",
    "azure": "blocklist.azure.json",
}


def _render_blocklist_txt(entries: list[dict[str, Any]]) -> str:
    header = "# artexpot-defense blocklist -- neutralized actors within TTL\n"
    body = "".join(f"{e['ip']}\n" for e in entries)
    return header + body


def _render(fmt: str, entries: list[dict[str, Any]]) -> str:
    if fmt == "fail2ban":
        return "".join(f"{e['ip']}\n" for e in entries)
    if fmt == "nginx":
        return "".join(f"deny {e['ip']};\n" for e in entries)
    if fmt == "cloudflare":
        # Cloudflare IP Lists API item shape.
        return json.dumps([{"ip": e["ip"]} for e in entries], ensure_ascii=False)
    if fmt == "azure":
        # Azure WAF / Front Door IP match-condition shape.
        return json.dumps([{"ipAddressOrRange": e["ip"]} for e in entries], ensure_ascii=False)
    raise ValueError(f"unknown feed format: {fmt!r}")


def _ensure_dir(path: str) -> None:
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)


def _atomic_write(path: str, content: str) -> None:
    _ensure_dir(path)
    directory = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".feed.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
