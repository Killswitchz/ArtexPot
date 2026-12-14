"""Central aggregator: consume honeypot/containment (and optional c2) JSONL logs,
maintain per-actor state, and decide observed -> suspected -> neutralized.

Engagement past a surface probe is required to neutralize; a probe alone never does.
Offsets + a per-record dedup id make restarts and log rotation neither lose nor
double-count events. The c2 callback log is optional: it is absent under the default
(defensive-only) compose profile, which must not error. Runtime is stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import asdict
from typing import Any, Callable

from defense import classify as classify_mod
from defense import ingest
from defense.canary import Canary
from defense.types import ActorState, Decision, Request

_RANK = {"observed": 0, "suspected": 1, "neutralized": 2}


class _DefaultSink:
    """Minimal built-in feed: appends decisions.jsonl only. Task 5's real Feed (with
    blocklist rendering) implements the same interface and is injected at the service
    entry point."""

    def __init__(self, decisions_path: str) -> None:
        self._path = decisions_path

    def record_decision(self, decision: Decision) -> None:
        directory = os.path.dirname(self._path) or "."
        os.makedirs(directory, exist_ok=True)
        with open(self._path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(decision.to_dict(), ensure_ascii=False) + "\n")

    def write_blocklist(self, actors: list[ActorState]) -> None:  # noqa: ARG002
        pass


class Aggregator:
    def __init__(
        self,
        log_specs: list[dict[str, str]],
        state_path: str,
        canary: Canary,
        *,
        feed: Any = None,
        decisions_path: str | None = None,
        classifier: Callable[..., Any] = classify_mod.classify,
        resolver: Any = None,
        min_containment_pages: int = 3,
        ttl: int = 86400,
        now: Callable[[], float] | None = None,
        active_window: int | None = None,
        window_provider: Callable[[], int | None] | None = None,
    ) -> None:
        if feed is None:
            if not decisions_path:
                raise ValueError("Aggregator requires either feed or decisions_path")
            feed = _DefaultSink(decisions_path)
        self._specs = log_specs
        self._state_path = state_path
        self._canary = canary
        self._feed = feed
        self._classify = classifier
        self._resolver = resolver
        self._min_containment = min_containment_pages
        self._ttl = ttl
        self._now = now or time.time
        self._active_window = active_window
        self._window_provider = window_provider
        self._offsets: dict[str, dict[str, int]] = {}
        self._actors: dict[str, ActorState] = {}
        self._seen: set[str] = set()
        self._load_state()

    # --- state persistence -------------------------------------------------
    def _load_state(self) -> None:
        try:
            with open(self._state_path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (FileNotFoundError, ValueError):
            return
        self._offsets = data.get("offsets", {})
        self._seen = set(data.get("seen_ids", []))
        for src, raw in data.get("actors", {}).items():
            self._actors[src] = ActorState(**raw)

    def _save_state(self) -> None:
        data = {
            "offsets": self._offsets,
            "seen_ids": list(self._seen),
            "actors": {src: asdict(actor) for src, actor in self._actors.items()},
        }
        directory = os.path.dirname(self._state_path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".aggstate.", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._state_path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # --- tailing with rotation detection -----------------------------------
    def _read_new_lines(self, path: str) -> list[str]:
        prev = self._offsets.get(path, {})
        try:
            stat = os.stat(path)
        except FileNotFoundError:
            return []  # absent c2 log is normal under the defensive-default profile
        inode, size = stat.st_ino, stat.st_size
        offset = prev.get("offset", 0)
        # Rotation/truncation: a new inode, or the file shrank below our offset.
        if (prev.get("inode") not in (None, inode)) or size < offset:
            offset = 0
        with open(path, "rb") as fh:
            fh.seek(offset)
            raw = fh.read()
        newline = raw.rfind(b"\n")
        if newline == -1:
            self._offsets[path] = {"offset": offset, "inode": inode, "size": size}
            return []
        complete = raw[: newline + 1]
        self._offsets[path] = {"offset": offset + len(complete), "inode": inode, "size": size}
        return [ln for ln in complete.decode("utf-8", "replace").split("\n") if ln.strip()]

    # --- main loop ---------------------------------------------------------
    def run_once(self) -> list[Decision]:
        if self._window_provider is not None:
            self._active_window = self._window_provider()  # re-read the live rotation window
        emitted: list[Decision] = []
        for spec in self._specs:
            source = spec.get("source", "")
            for line in self._read_new_lines(spec["path"]):
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(record, dict):
                    continue
                req = ingest.to_request(record, source=source)
                dedup = self._dedup_id(req)
                if dedup in self._seen:
                    continue
                self._seen.add(dedup)
                decision = self._process(req, record)
                if decision is not None:
                    emitted.append(decision)
        self._save_state()
        return emitted

    @staticmethod
    def _dedup_id(req: Request) -> str:
        # No `len` field: several log streams lack it. Body is capped so the key stays small.
        key = f"{req.ts}|{req.src}|{req.path}|{req.body[:256]}"
        return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()

    def _process(self, req: Request, record: dict[str, Any]) -> Decision | None:
        actor = self._actors.get(req.src)
        if actor is None:
            actor = ActorState(src=req.src, first_seen=req.ts)
            self._actors[req.src] = actor
        actor.last_seen = req.ts or actor.last_seen
        actor.request_count += 1
        if req.source and req.source not in actor.seen_sources:
            actor.seen_sources.append(req.source)

        hit = self._canary.recognize(record, now=self._now(), active_window=self._active_window)
        if hit is not None:
            actor.canary_hits += 1
            _add_signal(actor, "canary_in_window" if hit["in_window"] else "canary_out_of_window")
            req.canary_token = hit.get("canary_token")

        if req.cred_src:
            actor.cred_src_seen = True
            _add_signal(actor, "cred_src")

        if req.source == "containment":
            actor.containment_pages += 1
            _add_signal(actor, "containment_crawl")

        verdict = self._classify(req, actor, resolver=self._resolver)
        actor.cls = verdict.cls
        for signal in verdict.signals:
            _add_signal(actor, signal)

        target = self._decide(actor)
        if _RANK[target] <= _RANK[actor.decision]:
            return None  # monotonic: never downgrade, and no re-emit at the same state
        actor.decision = target
        decision = Decision(
            src=actor.src,
            state=target,
            cls=actor.cls,
            confidence=verdict.confidence,
            ttl=self._ttl,
            ts=self._now(),
            signals=list(actor.signals),
            reason=",".join(actor.signals),
        )
        self._feed.record_decision(decision)
        if target == "neutralized":
            self._feed.write_blocklist(self._neutralized_actors())
        return decision

    def _decide(self, actor: ActorState) -> str:
        in_window_canary = "canary_in_window" in actor.signals
        engaged = in_window_canary or actor.cred_src_seen or actor.containment_pages >= self._min_containment
        if actor.cls == "ai_agent" and engaged:
            return "neutralized"
        if actor.cls in ("ai_agent", "scanner"):
            return "suspected"
        return "observed"

    def _neutralized_actors(self) -> list[ActorState]:
        return [a for a in self._actors.values() if a.decision == "neutralized"]


def _add_signal(actor: ActorState, signal: str) -> None:
    if signal not in actor.signals:
        actor.signals.append(signal)


def _discover_log_specs(cfg: Any) -> list[dict[str, str]]:
    import glob

    specs: list[dict[str, str]] = []
    for path in sorted(glob.glob(os.path.join(cfg.log_dir, "*.jsonl"))):
        source = os.path.splitext(os.path.basename(path))[0]
        specs.append({"path": path, "source": source})
    # c2 callbacks are optional (present only under --profile offensive).
    specs.append({"path": cfg.c2_callbacks, "source": "c2"})
    return specs


def main() -> None:  # pragma: no cover - service entry point, exercised in E2E (Task 11)
    import importlib

    from defense import config as config_mod
    from defense import rotation

    cfg = config_mod.load()
    canary = Canary(cfg.canary_registry)
    feed: Any
    try:
        feed_mod = importlib.import_module("defense.feed")  # Task 5
        feed = feed_mod.Feed(cfg)
    except (ImportError, AttributeError):
        feed = _DefaultSink(cfg.decisions_path)
    aggregator = Aggregator(
        _discover_log_specs(cfg),
        os.path.join(cfg.state_dir, "aggregator_state.json"),
        canary,
        feed=feed,
        window_provider=lambda: rotation.active_window(cfg),  # resolve canary hits to the live window
    )
    while True:
        aggregator.run_once()
        time.sleep(2.0)


if __name__ == "__main__":
    main()
