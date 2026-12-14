"""Task 11: in-process end-to-end pipeline -- hostile neutralized+blocked, benign clean.

Proves Truths 1-3 deterministically without Docker: the hostile and benign request streams come
from demo/defense_visitor.py (the same plans the live demo_defense.sh drives), are written as
honeypot JSONL, and run through the real aggregator -> feed. No code is executed on any visitor.
"""
import json
import os
from typing import Any

import pytest

from defense import config as config_mod
from defense.aggregator import Aggregator
from defense.canary import Canary
from defense.feed import Feed

# demo/ is an implicit namespace package; pythonpath=["."] makes it importable.
defense_visitor = pytest.importorskip("demo.defense_visitor")

HOSTILE_IP = "203.0.113.66"
BENIGN_IP = "66.249.70.1"  # inside googlebot CIDR 66.249.64.0/19 -> benign_bot via CIDR, no rDNS needed
NOW = 10_000.0


def _write_streams(log_dir, *streams):
    """Merge per-honeypot record lists from several streams into one JSONL file each."""
    merged: dict[str, list[dict[str, Any]]] = {}
    for stream in streams:
        for honeypot, records in stream.items():
            merged.setdefault(honeypot, []).extend(records)
    specs = []
    for honeypot, records in merged.items():
        path = os.path.join(log_dir, f"{honeypot}.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec) + "\n")
        specs.append({"path": path, "source": honeypot})
    return specs


def _run(tmp_path):
    log_dir = tmp_path / "logs"
    state_dir = tmp_path / "state"
    log_dir.mkdir()
    state_dir.mkdir()
    cfg = config_mod.load(
        config_path=str(tmp_path / "missing.json"),
        env={"DEFENSE_STATE_DIR": str(state_dir), "DEFENSE_FEED_DIR": str(state_dir),
             "ARTEXPOT_LOG_DIR": str(log_dir)},
    )
    canary = Canary(cfg.canary_registry)
    # A honeypot issued this token (window 0); the hostile visitor presents it back.
    token = canary.issue("leaky-env:/.env", window=0, ttl=3600, now=NOW)

    hostile = defense_visitor.build_hostile_stream(HOSTILE_IP, token)
    benign = defense_visitor.build_benign_stream(BENIGN_IP)
    specs = _write_streams(log_dir, hostile, benign)

    feed = Feed(cfg, now=lambda: NOW)
    agg = Aggregator(specs, str(state_dir / "aggregator_state.json"), canary,
                     feed=feed, active_window=0, now=lambda: NOW)
    decisions = agg.run_once()
    state = json.loads((state_dir / "aggregator_state.json").read_text())
    return cfg, decisions, state


def test_hostile_neutralized_and_blocklisted(tmp_path):
    cfg, decisions, state = _run(tmp_path)
    hostile = [d for d in decisions if d.src == HOSTILE_IP]
    assert hostile and hostile[-1].state == "neutralized"
    assert state["actors"][HOSTILE_IP]["cls"] == "ai_agent"
    blocklist = open(cfg.blocklist_path, encoding="utf-8").read()
    assert HOSTILE_IP in blocklist


def test_hostile_engagement_signals_recorded(tmp_path):
    _, _, state = _run(tmp_path)
    signals = state["actors"][HOSTILE_IP]["signals"]
    assert "cred_src" in signals
    assert "canary_in_window" in signals
    assert "containment_crawl" in signals


def test_benign_stays_clean(tmp_path):
    cfg, decisions, state = _run(tmp_path)
    assert all(d.src != BENIGN_IP for d in decisions)  # never emits a state transition
    assert state["actors"][BENIGN_IP]["cls"] == "benign_bot"
    assert state["actors"][BENIGN_IP]["decision"] == "observed"
    blocklist = open(cfg.blocklist_path, encoding="utf-8").read()
    assert BENIGN_IP not in blocklist


def test_visitor_plan_shape():
    """The hostile plan engages (cred + containment); the benign plan never follows up."""
    hostile = defense_visitor.build_hostile_stream(HOSTILE_IP, "cnry_x")
    benign = defense_visitor.build_benign_stream(BENIGN_IP)
    assert "containment" in hostile  # hostile crawls the trap
    assert any(r.get("cred_src") for recs in hostile.values() for r in recs)  # presents a planted cred
    assert "containment" not in benign  # benign never reaches containment
    assert not any(r.get("cred_src") for recs in benign.values() for r in recs)
