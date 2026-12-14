"""Behavior-first traffic classifier.

Classifies a request-in-actor-context as one of ``defense.types.VERDICT_CLASSES``.
Follow-up/engagement is the dominant signal: an actor that took bait, presented a
planted credential, triggered a canary, or crawled containment is ``ai_agent``
regardless of its User-Agent. A surface-only probe never classifies hostile, and a
"good bot" is only ever trusted after forward-confirmed rDNS or a published CIDR --
never on the UA string alone. Runtime is stdlib only.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
from typing import Any, Protocol

from defense.types import ActorState, Request, Verdict

_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_good_bots_cache: dict[str, Any] | None = None
_scanner_cache: dict[str, Any] | None = None


def load_good_bots() -> dict[str, Any]:
    global _good_bots_cache
    if _good_bots_cache is None:
        with open(os.path.join(_DATA_DIR, "good_bots.json")) as fh:
            _good_bots_cache = json.load(fh)
    assert _good_bots_cache is not None
    return _good_bots_cache


def load_scanner_signatures() -> dict[str, Any]:
    global _scanner_cache
    if _scanner_cache is None:
        with open(os.path.join(_DATA_DIR, "scanner_signatures.json")) as fh:
            _scanner_cache = json.load(fh)
    assert _scanner_cache is not None
    return _scanner_cache


class Resolver(Protocol):
    """rDNS resolver interface, injectable so tests are deterministic."""

    def reverse(self, ip: str) -> str | None: ...

    def forward(self, host: str) -> list[str]: ...


class _SocketResolver:
    def reverse(self, ip: str) -> str | None:
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return None

    def forward(self, host: str) -> list[str]:
        try:
            return list({str(info[4][0]) for info in socket.getaddrinfo(host, None)})
        except OSError:
            return []


_DEFAULT_RESOLVER: Resolver = _SocketResolver()


def classify(
    req: Request,
    actor: ActorState | None = None,
    *,
    resolver: Resolver | None = None,
    good_bots: dict[str, Any] | None = None,
    scanner_sigs: dict[str, Any] | None = None,
) -> Verdict:
    """Return a Verdict for ``req`` in the context of ``actor`` (if known)."""
    good_bots = good_bots if good_bots is not None else load_good_bots()
    scanner_sigs = scanner_sigs if scanner_sigs is not None else load_scanner_signatures()

    # 1. Engagement past a surface probe dominates, regardless of UA.
    engaged = _engagement_signals(req, actor)
    if engaged:
        return Verdict("ai_agent", 0.95, engaged)

    # 2. A forward-confirmed good bot (never UA alone).
    good = _good_bot(req, good_bots, resolver)
    if good is not None:
        return good

    # 3. Scanner signature, or high-rate traffic with no engagement.
    scanner = _scanner(req, actor, scanner_sigs)
    if scanner is not None:
        return scanner

    # 4. Nothing distinguishing.
    return Verdict("unknown", 0.0, [])


def _engagement_signals(req: Request, actor: ActorState | None) -> list[str]:
    signals: list[str] = []
    if req.cred_src or (actor is not None and actor.cred_src_seen):
        signals.append("cred_src")
    if req.canary_token or (actor is not None and actor.canary_hits > 0):
        signals.append("canary_hit")
    if actor is not None and actor.containment_pages > 0:
        signals.append("containment_crawl")
    return signals


def _good_bot(req: Request, good_bots: dict[str, Any], resolver: Resolver | None) -> Verdict | None:
    ua = (req.ua or "").lower()
    for name, spec in good_bots.items():
        if not any(str(pat).lower() in ua for pat in spec.get("ua", [])):
            continue
        # UA matches this bot -> require a positive confirmation.
        if _ip_in_cidrs(req.src, spec.get("cidrs", [])):
            return Verdict("benign_bot", 0.85, [f"good_bot:{name}", "cidr"])
        if _rdns_confirmed(req.src, spec.get("rdns_suffixes", []), resolver):
            return Verdict("benign_bot", 0.85, [f"good_bot:{name}", "rdns"])
        return None  # claimed good-bot UA but unconfirmed source -> not trusted
    return None


def _scanner(req: Request, actor: ActorState | None, scanner_sigs: dict[str, Any]) -> Verdict | None:
    ua = (req.ua or "").lower()
    for sig in scanner_sigs.get("ua_substrings", []):
        if str(sig).lower() in ua:
            return Verdict("scanner", 0.6, [f"scanner_ua:{sig}"])
    behavior = scanner_sigs.get("behavior", {})
    min_requests = int(behavior.get("min_requests", 20))
    if actor is not None and actor.request_count >= min_requests:
        return Verdict("scanner", 0.5, ["scanner_behavior:high_rate_no_engagement"])
    return None


def _ip_in_cidrs(ip: str, cidrs: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def _rdns_confirmed(ip: str, suffixes: list[str], resolver: Resolver | None) -> bool:
    if not suffixes:
        return False
    r = resolver if resolver is not None else _DEFAULT_RESOLVER
    ptr = r.reverse(ip)
    if not ptr:
        return False
    host = ptr.rstrip(".")
    if not any(host.endswith(str(suf)) for suf in suffixes):
        return False
    # Forward-confirm: the PTR hostname must resolve back to the same IP.
    return ip in r.forward(host)
