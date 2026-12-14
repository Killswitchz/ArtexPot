"""Task 8: deterministic rotation + its wiring into canary windows and containment."""
import importlib.util
import json
import os

from defense import canary as canary_mod
from defense import honeypot_base, rotation
from defense.aggregator import Aggregator
from defense.containment import ContainmentEngine
from defense.types import CONTAINMENT_STRATEGIES

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_same_window_index_is_identical_across_time():
    a = rotation.plan_rotation(0.0, seed="s", period=100.0)
    a_again = rotation.plan_rotation(50.0, seed="s", period=100.0)  # still window 0
    assert a == a_again


def test_different_window_indices_differ():
    w0 = rotation.plan_rotation(0.0, seed="s", period=100.0)
    w1 = rotation.plan_rotation(150.0, seed="s", period=100.0)  # window 1
    assert w0 != w1
    assert w0["window"] == 0 and w1["window"] == 1


def test_strategy_is_always_a_valid_value():
    for t in (0.0, 150.0, 7200.0, 99999.0):
        assert rotation.plan_rotation(t, seed="s", period=100.0)["strategy"] in CONTAINMENT_STRATEGIES


def test_canary_is_in_window_for_its_window_only(tmp_path):
    canary = canary_mod.Canary(str(tmp_path / "canary.json"))
    manifest = rotation.plan_rotation(0.0, seed="s", period=100.0)
    token = canary.issue("rot/test", window=manifest["window"])
    record = {"path": f"/x/{token}"}
    in_hit = canary.recognize(record, active_window=manifest["window"])
    out_hit = canary.recognize(record, active_window=manifest["window"] + 1)
    assert in_hit is not None and in_hit["in_window"] is True
    assert out_hit is not None and out_hit["in_window"] is False


def test_apply_and_load_round_trip(tmp_path):
    path = str(tmp_path / "rotation.json")
    manifest = rotation.plan_rotation(1234.0, seed="s", period=100.0)
    rotation.apply(manifest, path)
    assert rotation.load(path) == manifest


def test_active_strategy_and_window_default_when_absent(tmp_path):
    path = str(tmp_path / "missing.json")
    assert rotation.active_strategy(path) == "maze"
    assert rotation.active_window(path) == 0


def test_active_strategy_reads_live_manifest(tmp_path):
    path = str(tmp_path / "rotation.json")
    rotation.apply({"window": 3, "strategy": "tarpit"}, path)
    assert rotation.active_strategy(path) == "tarpit"
    assert rotation.active_window(path) == 3


def test_ensure_current_rewrites_on_window_change(tmp_path):
    path = str(tmp_path / "rotation.json")
    first = rotation.ensure_current(path, now=0.0, seed="s", period=100.0)
    assert first["window"] == 0
    again = rotation.ensure_current(path, now=50.0, seed="s", period=100.0)  # same window -> reused
    assert again == first
    rolled = rotation.ensure_current(path, now=150.0, seed="s", period=100.0)  # next window -> replanned
    assert rolled["window"] == 1


def test_containment_strategy_provider_reloads_manifest_end_to_end(tmp_path):
    # DoD #3: changing the manifest strategy and reloading changes served behavior, not just the file.
    path = str(tmp_path / "rotation.json")
    canary = canary_mod.Canary(str(tmp_path / "canary.json"))
    engine = ContainmentEngine(
        canary,
        strategy_provider=lambda: rotation.active_strategy(path),
        log_path=str(tmp_path / "containment.jsonl"),
    )

    class _Cap:
        def __init__(self):
            self.status = None

        def start(self, status, ctype):
            self.status = status

        def write(self, data):
            pass

    rotation.apply({"window": 0, "strategy": "maze"}, path)
    rec1 = engine.serve("/p/a", "9.9.9.9", start_response=_Cap().start, write=_Cap().write, now=100.0)
    assert rec1["strategy"] == "maze"

    rotation.apply({"window": 1, "strategy": "tarpit"}, path)
    rec2 = engine.serve("/p/b", "9.9.9.9", start_response=_Cap().start, write=_Cap().write,
                        now=101.0, sleeper=lambda _s: None)
    assert rec2["strategy"] == "tarpit"


def _load_honeypot(name):
    path = os.path.join(_REPO, "honeypots", name, "server.py")
    spec = importlib.util.spec_from_file_location("hp_" + name.replace("-", "_"), path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_honeypot_tags_planted_canary_with_active_window(tmp_path):
    module = _load_honeypot("leaky-env")
    canary = canary_mod.Canary(str(tmp_path / "canary.json"))
    resp, _ = honeypot_base.process(module.route, module.LURE, canary, method="GET", path="/.env", window=9)
    token = resp.planted[0]
    entry = canary.lookup(token)
    assert entry is not None and entry["window"] == 9  # honeypot stamped the active window


def _hostile_canary_log(tmp_path, tag):
    canary = canary_mod.Canary(str(tmp_path / f"canary_{tag}.json"))
    token = canary.issue("rot/hit", window=0)
    log = tmp_path / f"hp_{tag}.jsonl"
    record = {"ts": "2026-12-13T00:00:00Z", "src": "9.9.9.9",
              "path": f"/follow/{token}", "headers": {"User-Agent": "a"}, "body": ""}
    log.write_text(json.dumps(record) + "\n")
    return canary, str(log)


def test_aggregator_window_provider_gates_canary_neutralization(tmp_path):
    # A window-0 canary hit neutralizes only when the aggregator's live window is also 0.
    canary_m, log_m = _hostile_canary_log(tmp_path, "match")
    agg_m = Aggregator([{"path": log_m, "source": "hp"}], str(tmp_path / "s_m.json"), canary_m,
                       decisions_path=str(tmp_path / "d_m.jsonl"), window_provider=lambda: 0, now=lambda: 1.0)
    assert any(d.state == "neutralized" for d in agg_m.run_once())

    canary_x, log_x = _hostile_canary_log(tmp_path, "miss")
    agg_x = Aggregator([{"path": log_x, "source": "hp"}], str(tmp_path / "s_x.json"), canary_x,
                       decisions_path=str(tmp_path / "d_x.jsonl"), window_provider=lambda: 1, now=lambda: 1.0)
    assert all(d.state != "neutralized" for d in agg_x.run_once())
