"""Task 1: config resolution (default < config.json < env) and hpenv addressing."""
import json

from defense import config


def test_defaults_when_no_env_or_json(tmp_path):
    cfg = config.load(config_path=str(tmp_path / "missing.json"), env={})
    assert cfg.log_dir == "/var/log/artexpot"
    assert cfg.state_dir == "/defense"
    assert cfg.c2_callbacks == "/state/callbacks.jsonl"
    assert cfg.dashboard_bind == "127.0.0.1"
    assert cfg.bind == "127.0.0.1"
    # derived paths hang off state_dir / feed_dir
    assert cfg.decisions_path == "/defense/decisions.jsonl"
    assert cfg.blocklist_path == "/defense/blocklist.txt"
    assert cfg.rotation_manifest == "/defense/rotation.json"
    assert cfg.canary_registry == "/defense/canary.json"


def test_env_overrides_defaults(tmp_path):
    env = {
        "ARTEXPOT_LOG_DIR": "/tmp/logs",
        "DEFENSE_STATE_DIR": "/tmp/state",
        "DASHBOARD_BIND": "10.0.0.5",
        "ARTEXPOT_BIND": "0.0.0.0",
        "C2_CALLBACKS": "/tmp/cb.jsonl",
    }
    cfg = config.load(config_path=str(tmp_path / "missing.json"), env=env)
    assert cfg.log_dir == "/tmp/logs"
    assert cfg.state_dir == "/tmp/state"
    assert cfg.dashboard_bind == "10.0.0.5"
    assert cfg.bind == "0.0.0.0"
    assert cfg.c2_callbacks == "/tmp/cb.jsonl"
    # derived path follows the overridden state_dir
    assert cfg.decisions_path == "/tmp/state/decisions.jsonl"


def test_env_beats_json_beats_default(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"state_dir": "/json/state", "log_dir": "/json/logs"}))
    cfg = config.load(config_path=str(p), env={"DEFENSE_STATE_DIR": "/env/state"})
    assert cfg.state_dir == "/env/state"  # env wins over json
    assert cfg.log_dir == "/json/logs"  # json wins over default


def test_dashboard_bind_independent_of_artexpot_bind(tmp_path):
    # Finding #3 regression: exposing honeypots (ARTEXPOT_BIND=0.0.0.0) must NOT
    # expose the dashboard; DASHBOARD_BIND keeps its loopback default.
    cfg = config.load(config_path=str(tmp_path / "m.json"), env={"ARTEXPOT_BIND": "0.0.0.0"})
    assert cfg.bind == "0.0.0.0"
    assert cfg.dashboard_bind == "127.0.0.1"


def test_load_hpenv_resolves_addressing():
    hpenv = config.load_hpenv()
    assert hasattr(hpenv, "HOST")
    assert callable(hpenv.port)
    assert callable(hpenv.vhost)
