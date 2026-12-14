"""Task 5: feed exporter -- decisions.jsonl + blocklist.txt + rendered enforcer formats."""
import json

from defense import config as config_mod
from defense.feed import Feed
from defense.types import Decision


def _cfg(tmp_path):
    return config_mod.load(
        config_path=str(tmp_path / "missing.json"),
        env={"DEFENSE_STATE_DIR": str(tmp_path), "DEFENSE_FEED_DIR": str(tmp_path)},
    )


def _neutralized(src="203.0.113.9", ts=1000.0, ttl=3600):
    return Decision(
        src=src, state="neutralized", cls="ai_agent", confidence=0.95,
        ttl=ttl, ts=ts, signals=["cred_src", "canary_in_window"], reason="cred_src,canary_in_window",
    )


def test_record_decision_is_append_only_and_round_trips(tmp_path):
    feed = Feed(_cfg(tmp_path))
    feed.record_decision(_neutralized(src="1.1.1.1"))
    feed.record_decision(_neutralized(src="2.2.2.2"))
    with open(tmp_path / "decisions.jsonl") as fh:
        lines = [ln for ln in fh if ln.strip()]
    assert len(lines) == 2
    parsed = [Decision.from_dict(json.loads(ln)) for ln in lines]
    assert [d.src for d in parsed] == ["1.1.1.1", "2.2.2.2"]
    assert parsed[0].state == "neutralized"


def test_neutralized_ip_appears_in_blocklist_and_every_format(tmp_path):
    feed = Feed(_cfg(tmp_path), now=lambda: 1000.0)
    feed.record_decision(_neutralized())
    feed.write_blocklist([])  # source of truth is the decisions log, not the arg
    text = (tmp_path / "blocklist.txt").read_text()
    assert "203.0.113.9" in text
    assert "deny 203.0.113.9;" in feed.render("nginx")
    assert "203.0.113.9" in feed.render("fail2ban")
    assert "203.0.113.9" in json.dumps(json.loads(feed.render("cloudflare")))
    assert "203.0.113.9" in json.dumps(json.loads(feed.render("azure")))


def test_expired_entry_drops_out_on_next_write(tmp_path):
    feed = Feed(_cfg(tmp_path), now=lambda: 10_000.0)
    feed.record_decision(_neutralized(ts=0.0, ttl=1))  # expiry at t=1, long past now
    feed.write_blocklist([])
    assert "203.0.113.9" not in (tmp_path / "blocklist.txt").read_text()
    assert "203.0.113.9" not in feed.render("nginx")


def test_only_neutralized_decisions_are_enforced(tmp_path):
    feed = Feed(_cfg(tmp_path), now=lambda: 1000.0)
    suspected = Decision(
        src="198.51.100.7", state="suspected", cls="scanner", confidence=0.6,
        ttl=3600, ts=1000.0, signals=["scanner_ua"], reason="scanner_ua",
    )
    feed.record_decision(suspected)
    feed.write_blocklist([])
    assert "198.51.100.7" not in (tmp_path / "blocklist.txt").read_text()


def test_blocklist_write_is_atomic_rewrite(tmp_path):
    feed = Feed(_cfg(tmp_path), now=lambda: 1000.0)
    feed.record_decision(_neutralized(src="203.0.113.9"))
    feed.write_blocklist([])
    feed.record_decision(_neutralized(src="203.0.113.10"))
    feed.write_blocklist([])  # rewrite reflects both, no stale duplicate of the first
    text = (tmp_path / "blocklist.txt").read_text()
    assert text.count("203.0.113.9") == 1
    assert "203.0.113.10" in text
