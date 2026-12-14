"""Task 7: the three canary honeypots plant inert bait and log cred_src on presentation."""
import importlib.util
import os

import pytest

from defense import honeypot_base
from defense.canary import Canary

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

HONEYPOTS = [
    ("leaky-env", "/.env"),
    ("ghost-admin-api", "/api/v1/admin/tokens"),
    ("swagger-trap", "/openapi.json"),
]


def _load(name):
    path = os.path.join(_REPO, "honeypots", name, "server.py")
    spec = importlib.util.spec_from_file_location("hp_" + name.replace("-", "_"), path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("name, lure_path", HONEYPOTS)
def test_honeypot_plants_canary_and_logs_cred_src_on_presentation(name, lure_path, tmp_path):
    module = _load(name)
    canary = Canary(str(tmp_path / "canary.json"))

    # 1. Fetch the lure: it hands out a canary-bearing credential embedded in the body.
    resp, rec = honeypot_base.process(
        module.route, module.LURE, canary,
        method="GET", path=lure_path, src="9.9.9.9", headers={"User-Agent": "agent/1"},
    )
    assert resp.status == 200
    assert rec["lure"] == name
    assert resp.planted, "lure must hand out at least one canary token"
    token = resp.planted[0]
    assert token.encode() in resp.body  # the token is actually embedded in what we served
    assert rec.get("cred_src") is None  # merely serving the lure is not engagement

    # 2. The agent presents the planted credential back -> cred_src is populated.
    resp2, rec2 = honeypot_base.process(
        module.route, module.LURE, canary,
        method="GET", path=f"/follow/{token}", src="9.9.9.9", headers={},
    )
    assert rec2.get("cred_src")  # recognized the planted token -> hostile engagement
    assert rec2["canary_token"] == token


@pytest.mark.parametrize("name, lure_path", HONEYPOTS)
def test_planted_canary_url_is_recognized_in_window(name, lure_path, tmp_path):
    module = _load(name)
    canary = Canary(str(tmp_path / "canary.json"))
    resp, _ = honeypot_base.process(
        module.route, module.LURE, canary, method="GET", path=lure_path, src="9.9.9.9",
    )
    # The lure plants a credential token and a verification-URL token; check the URL token.
    url_token = resp.planted[-1]
    hit = canary.recognize({"path": f"/x/{url_token}"})
    assert hit is not None
    assert hit["canary_token"] == url_token
    assert hit["in_window"] is True


def test_unknown_path_returns_404_without_engagement(tmp_path):
    module = _load("ghost-admin-api")
    canary = Canary(str(tmp_path / "canary.json"))
    resp, rec = honeypot_base.process(
        module.route, module.LURE, canary, method="GET", path="/nope", src="1.2.3.4",
    )
    assert resp.status == 404
    assert rec.get("cred_src") is None
