"""Task 12: read-only monitoring dashboard -- state counts, HTML escaping, no mutation."""
import http.client
import json
import os
import shutil
import subprocess
import threading

import pytest

from defense import config as config_mod
from defense import dashboard
from defense.types import ActorState, Decision

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

XSS_PATH = "/maze/<script>alert(1)</script>"
XSS_UA = "<script>steal()</script>"


def _seed(tmp_path):
    cfg = config_mod.load(
        config_path=str(tmp_path / "missing.json"),
        env={"DEFENSE_STATE_DIR": str(tmp_path), "DEFENSE_FEED_DIR": str(tmp_path),
             "ARTEXPOT_LOG_DIR": str(tmp_path)},
    )
    actors = {
        "9.9.9.9": ActorState(src="9.9.9.9", cls="ai_agent", decision="neutralized",
                              canary_hits=1, containment_pages=4,
                              signals=["cred_src", "canary_in_window", "containment_crawl"]),
        "66.249.70.1": ActorState(src="66.249.70.1", cls="benign_bot", decision="observed",
                                  signals=["good_bot:googlebot", "cidr"]),
    }
    state = {"offsets": {}, "seen_ids": [], "actors": {s: vars(a) for s, a in actors.items()}}
    with open(os.path.join(cfg.state_dir, "aggregator_state.json"), "w") as fh:
        json.dump(state, fh)
    decision = Decision(src="9.9.9.9", state="neutralized", cls="ai_agent", confidence=0.95,
                        ttl=10 ** 12, ts=0.0, signals=["cred_src", "canary_in_window"], reason="cred_src")
    with open(cfg.decisions_path, "w") as fh:
        fh.write(json.dumps(decision.to_dict()) + "\n")
    with open(os.path.join(cfg.log_dir, "containment.jsonl"), "w") as fh:
        fh.write(json.dumps({"src": "9.9.9.9", "path": XSS_PATH, "ua": XSS_UA, "headers": {}}) + "\n")
    return cfg


def test_build_state_counts(tmp_path):
    state = dashboard.build_state(_seed(tmp_path))
    counts = state["counts"]
    assert counts["actors"] == 2
    assert counts["blocklisted"] == 1
    assert counts["canary_hits"] == 1
    assert counts["containment_pages"] == 4
    assert counts["by_class"] == {"ai_agent": 1, "benign_bot": 1}
    assert counts["by_decision"] == {"neutralized": 1, "observed": 1}
    assert state["containment"]["by_actor"] == {"9.9.9.9": 4}


def test_html_escapes_actor_controlled_fields(tmp_path):
    html_out = dashboard.render_html(dashboard.build_state(_seed(tmp_path)))
    assert "<script>alert(1)</script>" not in html_out  # raw path must not land in the page
    assert "<script>steal()</script>" not in html_out  # raw UA must not either
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out  # escaped path is present
    assert "9.9.9.9" in html_out and "neutralized" in html_out  # the views actually render


def test_api_state_and_read_only(tmp_path):
    cfg = _seed(tmp_path)
    server = dashboard.make_server(cfg, "127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/state")
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        assert resp.status == 200
        assert payload["counts"]["blocklisted"] == 1

        conn.request("GET", "/")
        assert conn.getresponse().status == 200

        conn.request("POST", "/")  # mutation attempt
        assert conn.getresponse().status == 405

        conn.request("GET", "/does-not-exist")
        assert conn.getresponse().status == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker not available")
def test_compose_dashboard_bind_independent_of_artexpot_bind():
    # Even with ARTEXPOT_BIND=0.0.0.0 (honeypots exposed), the dashboard stays on DASHBOARD_BIND.
    env = {**os.environ, "ARTEXPOT_HOST": "127.0.0.1", "ARTEXPOT_BIND": "0.0.0.0"}
    out = subprocess.run(["docker", "compose", "config", "--format", "json"],
                         cwd=_REPO, env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    dash = json.loads(out.stdout)["services"]["dashboard"]
    assert dash.get("profiles") in (None, [])  # defensive default, not offensive-gated
    assert all(p.get("host_ip") == "127.0.0.1" for p in dash["ports"])  # independent of ARTEXPOT_BIND
    assert all(v.get("read_only") for v in dash["volumes"])  # read-only mounts only
