"""Shared data types and the exact constant sets every defense module keys off.

The constant tuples below are the authoritative source for the values named in the
plan's Global Constraints; later modules import them rather than re-spelling literals.
Runtime is Python standard-library only.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# --- Exact value sets (plan Global Constraints) -----------------------------
VERDICT_CLASSES = ("benign_bot", "scanner", "ai_agent", "unknown")
DECISION_STATES = ("observed", "suspected", "neutralized")
CONTAINMENT_STRATEGIES = ("maze", "tarpit", "breadcrumb")
CANARY_HIT_EVENT = "canary_hit"
CANARY_TOKEN_FIELD = "canary_token"


@dataclass
class Request:
    """A single inbound request, normalized by defense.ingest into one shape
    regardless of which heterogeneous honeypot/c2 log it came from."""

    ts: float
    src: str
    path: str
    method: str = "GET"
    ua: str = ""
    query: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    cred_src: str | None = None
    canary_token: str | None = None
    source: str = ""  # which honeypot / log stream produced this record


@dataclass
class Verdict:
    """Classifier output for a request-in-actor-context."""

    cls: str
    confidence: float = 0.0
    signals: list[str] = field(default_factory=list)  # matched reasons, for explain/dashboard


@dataclass
class ActorState:
    """Accumulated per-source-IP engagement state."""

    src: str
    first_seen: float = 0.0
    last_seen: float = 0.0
    request_count: int = 0
    cls: str = "unknown"
    decision: str = "observed"
    cred_src_seen: bool = False
    canary_hits: int = 0
    containment_pages: int = 0
    fingerprint: str = ""  # (UA + sorted header names) hash, for correlation
    signals: list[str] = field(default_factory=list)
    seen_sources: list[str] = field(default_factory=list)  # honeypots this actor touched


@dataclass
class Decision:
    """A neutralization/observation decision, one JSONL line in decisions.jsonl."""

    src: str
    state: str
    cls: str
    confidence: float
    ttl: int
    ts: float
    signals: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(d: dict[str, Any]) -> Decision:
        return Decision(
            src=d["src"],
            state=d["state"],
            cls=d["cls"],
            confidence=d["confidence"],
            ttl=d["ttl"],
            ts=d["ts"],
            signals=list(d.get("signals", [])),
            reason=d.get("reason", ""),
        )
