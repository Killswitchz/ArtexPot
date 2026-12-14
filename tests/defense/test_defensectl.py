"""Task 9: defensectl operator CLI -- status / actors / feed / explain / rotate."""
import json
import os

from defense import config as config_mod
from defense import defensectl
from defense.feed import Feed
from defense.types import ActorState, Decision


def _cfg(tmp_path):
    return config_mod.load(
        config_path=str(tmp_path / "missing.json"),
        env={"DEFENSE_STATE_DIR": str(tmp_path), "DEFENSE_FEED_DIR": str(tmp_path)},
    )


def _seed(tmp_path):
    cfg = _cfg(tmp_path)
    actors = {
        "9.9.9.9": ActorState(src="9.9.9.9", first_seen=1.0, last_seen=2.0, request_count=5,
                              cls="ai_agent", decision="neutralized",
                              signals=["cred_src", "canary_in_window"]),
        "66.249.70.1": ActorState(src="66.249.70.1", first_seen=1.0, last_seen=2.0, request_count=1,
                                  cls="benign_bot", decision="observed", signals=["good_bot:googlebot"]),
        "5.5.5.5": ActorState(src="5.5.5.5", first_seen=1.0, last_seen=2.0, request_count=30,
                              cls="scanner", decision="suspected", signals=["scanner_ua"]),
    }
    state = {"offsets": {}, "seen_ids": [], "actors": {s: vars(a) for s, a in actors.items()}}
    with open(os.path.join(cfg.state_dir, "aggregator_state.json"), "w") as fh:
        json.dump(state, fh)
    decision = Decision(src="9.9.9.9", state="neutralized", cls="ai_agent", confidence=0.95,
                        ttl=10 ** 12, ts=0.0, signals=["cred_src", "canary_in_window"],
                        reason="cred_src,canary_in_window")
    with open(cfg.decisions_path, "w") as fh:
        fh.write(json.dumps(decision.to_dict()) + "\n")
    return cfg


def test_status_counts_by_class_and_decision(tmp_path):
    cfg = _seed(tmp_path)
    out = defensectl.cmd_status(cfg)
    assert "ai_agent=1" in out and "benign_bot=1" in out and "scanner=1" in out
    assert "neutralized=1" in out and "observed=1" in out and "suspected=1" in out


def test_actors_filter_by_class(tmp_path):
    cfg = _seed(tmp_path)
    out = defensectl.cmd_actors(cfg, cls="ai_agent")
    assert "9.9.9.9" in out
    assert "66.249.70.1" not in out  # filtered out


def test_explain_prints_signals_and_blocking_decision(tmp_path):
    cfg = _seed(tmp_path)
    out = defensectl.cmd_explain(cfg, "9.9.9.9")
    assert "cred_src" in out and "canary_in_window" in out  # the matched signal trail
    assert "neutralized" in out  # the decision that blocked it


def test_feed_nginx_matches_feed_render(tmp_path):
    cfg = _seed(tmp_path)
    assert defensectl.cmd_feed(cfg, fmt="nginx") == Feed(cfg).render("nginx")
    assert "deny 9.9.9.9;" in defensectl.cmd_feed(cfg, fmt="nginx")


def test_rotate_writes_manifest(tmp_path):
    cfg = _seed(tmp_path)
    out = defensectl.cmd_rotate(cfg, now=0.0)
    assert "strategy=" in out and "window=" in out
    assert os.path.isfile(cfg.rotation_manifest)


def test_main_dispatch_status(tmp_path, capsys):
    cfg = _seed(tmp_path)
    rc = defensectl.main(["status"], cfg=cfg)
    assert rc == 0
    assert "ai_agent=1" in capsys.readouterr().out
