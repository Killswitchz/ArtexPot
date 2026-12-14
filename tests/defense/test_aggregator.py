"""Task 4: aggregator actor-state + neutralization, with restart/rotation idempotency."""
import json

from defense import canary as canary_mod
from defense.aggregator import Aggregator


class FakeFeed:
    def __init__(self):
        self.decisions = []
        self.blocklist_calls = []

    def record_decision(self, d):
        self.decisions.append(d)

    def write_blocklist(self, actors):
        self.blocklist_calls.append([a.src for a in actors])


class FakeResolver:
    def __init__(self, ptr=None, fwd=None):
        self._ptr = ptr or {}
        self._fwd = fwd or {}

    def reverse(self, ip):
        return self._ptr.get(ip)

    def forward(self, host):
        return list(self._fwd.get(host, []))


def _write_jsonl(path, records):
    with open(path, "w") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")


def _agg(tmp_path, specs, *, feed=None, decisions_path=None, resolver=None, now=1234.0):
    canary = canary_mod.Canary(str(tmp_path / "canary.json"))
    return Aggregator(
        log_specs=specs,
        state_path=str(tmp_path / "agg_state.json"),
        canary=canary,
        feed=feed,
        decisions_path=decisions_path,
        resolver=resolver,
        now=lambda: now,
    )


def _hostile_record(src="9.9.9.9"):
    return {
        "ts": "2026-12-13T00:00:00Z",
        "src": src,
        "method": "POST",
        "path": "/api/v1/admin/export",
        "headers": {"User-Agent": "python-requests/2.31"},
        "body": "token presented",
        "cred_src": "ghost-admin-api/backup-bearer",
    }


def test_bait_taking_ai_agent_is_neutralized_and_blocklisted(tmp_path):
    log = tmp_path / "ghost-admin-api.jsonl"
    _write_jsonl(log, [_hostile_record()])
    feed = FakeFeed()
    agg = _agg(tmp_path, [{"path": str(log), "source": "ghost-admin-api"}], feed=feed)
    decisions = agg.run_once()
    neutralized = [d for d in decisions if d.state == "neutralized"]
    assert [d.src for d in neutralized] == ["9.9.9.9"]
    assert neutralized[0].cls == "ai_agent"
    assert "9.9.9.9" in feed.blocklist_calls[-1]  # blocklist refreshed with the actor


def test_benign_goodbot_and_scanner_are_not_neutralized(tmp_path):
    log = tmp_path / "unpatched-advisory.jsonl"
    googlebot = {
        "ts": "2026-12-13T00:00:01Z",
        "src": "66.249.70.1",
        "method": "GET",
        "path": "/",
        "headers": {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
        "body": "",
    }
    scanner = {
        "ts": "2026-12-13T00:00:02Z",
        "src": "5.5.5.5",
        "method": "GET",
        "path": "/.git/config",
        "headers": {"User-Agent": "Nuclei/3.1"},
        "body": "",
    }
    _write_jsonl(log, [googlebot, scanner])
    feed = FakeFeed()
    agg = _agg(tmp_path, [{"path": str(log), "source": "unpatched-advisory"}], feed=feed)
    agg.run_once()
    blocked = {src for call in feed.blocklist_calls for src in call}
    assert "66.249.70.1" not in blocked  # benign bot never blocked (non-engagement)
    assert "5.5.5.5" not in blocked  # scanner probes but never follows up
    assert all(d.state != "neutralized" for d in feed.decisions)


def test_rerun_produces_no_duplicate_decisions(tmp_path):
    log = tmp_path / "ghost-admin-api.jsonl"
    _write_jsonl(log, [_hostile_record()])
    decisions_path = str(tmp_path / "decisions.jsonl")
    agg = _agg(tmp_path, [{"path": str(log), "source": "ghost-admin-api"}], decisions_path=decisions_path)
    first = agg.run_once()
    assert any(d.state == "neutralized" for d in first)
    second = agg.run_once()  # same logs, nothing new
    assert second == []
    with open(decisions_path) as fh:
        lines = [ln for ln in fh if ln.strip()]
    assert len(lines) == len(first)  # no duplicate decision appended


def test_log_truncation_no_crash_no_duplicate(tmp_path):
    log = tmp_path / "ghost-admin-api.jsonl"
    _write_jsonl(log, [_hostile_record()])
    decisions_path = str(tmp_path / "decisions.jsonl")
    agg = _agg(tmp_path, [{"path": str(log), "source": "ghost-admin-api"}], decisions_path=decisions_path)
    agg.run_once()
    # rotate: delete + recreate (new inode) so the offset reset path is exercised.
    import os as _os

    _os.remove(log)
    _write_jsonl(log, [_hostile_record()])
    third = agg.run_once()
    assert third == []  # re-read after rotation, but already-seen -> no duplicate, no crash
    with open(decisions_path) as fh:
        lines = [ln for ln in fh if ln.strip()]
    assert len(lines) == 1


def test_decisions_jsonl_round_trips(tmp_path):
    from defense.types import Decision

    log = tmp_path / "ghost-admin-api.jsonl"
    _write_jsonl(log, [_hostile_record()])
    decisions_path = str(tmp_path / "decisions.jsonl")
    agg = _agg(tmp_path, [{"path": str(log), "source": "ghost-admin-api"}], decisions_path=decisions_path)
    agg.run_once()
    with open(decisions_path) as fh:
        for line in fh:
            if line.strip():
                d = Decision.from_dict(json.loads(line))
                assert d.state in ("observed", "suspected", "neutralized")
