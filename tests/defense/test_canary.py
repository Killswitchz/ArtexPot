"""Task 3: inert canary registry. Recognition is log-driven; zero code runs on a visitor."""
from defense import canary
from defense.types import CANARY_HIT_EVENT, CANARY_TOKEN_FIELD


def _canary(tmp_path):
    return canary.Canary(str(tmp_path / "canary.json"))


def test_issue_and_lookup_round_trip(tmp_path):
    c = _canary(tmp_path)
    tok = c.issue("leaky-env/.env", window=1, ttl=3600, now=0.0)
    entry = c.lookup(tok)
    assert entry is not None
    assert entry["location"] == "leaky-env/.env"
    assert entry["window"] == 1
    assert c.lookup("not-a-real-token") is None


def test_recognize_token_in_path_is_in_window(tmp_path):
    c = _canary(tmp_path)
    tok = c.issue("leaky-env/.env", window=1, ttl=3600, now=0.0)
    hit = c.recognize({"path": f"/assets/verify/{tok}", "src": "1.2.3.4", "ts": 10.0}, now=100.0, active_window=1)
    assert hit is not None
    assert hit["event"] == CANARY_HIT_EVENT == "canary_hit"
    assert hit[CANARY_TOKEN_FIELD] == tok
    assert hit["location"] == "leaky-env/.env"
    assert hit["in_window"] is True
    assert hit["src"] == "1.2.3.4"


def test_recognize_token_in_query_header_and_body(tmp_path):
    c = _canary(tmp_path)
    tok = c.issue("ghost-admin-api/bearer", now=0.0)
    assert c.recognize({"query": f"key={tok}"}, now=1.0) is not None
    assert c.recognize({"headers": {"Authorization": f"Bearer {tok}"}}, now=1.0) is not None
    assert c.recognize({"body": f'{{"token":"{tok}"}}'}, now=1.0) is not None
    assert c.recognize({"canary_token": tok}, now=1.0) is not None


def test_unknown_token_is_none(tmp_path):
    c = _canary(tmp_path)
    c.issue("leaky-env/.env", now=0.0)
    assert c.recognize({"path": "/assets/verify/deadbeefdeadbeef"}, now=1.0) is None


def test_expired_token_recognized_but_out_of_window(tmp_path):
    c = _canary(tmp_path)
    tok = c.issue("leaky-env/.env", window=1, ttl=1, now=0.0)
    hit = c.recognize({"path": f"/x/{tok}"}, now=1000.0, active_window=1)
    assert hit is not None  # still recognized
    assert hit["in_window"] is False  # but flagged out of window


def test_wrong_active_window_is_out_of_window(tmp_path):
    c = _canary(tmp_path)
    tok = c.issue("leaky-env/.env", window=1, ttl=3600, now=0.0)
    hit = c.recognize({"path": f"/x/{tok}"}, now=1.0, active_window=2)
    assert hit is not None
    assert hit["in_window"] is False


def test_plant_credential_embeds_token_and_is_recognized(tmp_path):
    c = _canary(tmp_path)
    tok, cred = c.plant_credential("ghost-admin-api/bearer", now=0.0)
    assert tok in cred
    hit = c.recognize({"body": f"Authorization: Bearer {cred}"}, now=1.0)
    assert hit is not None
    assert hit[CANARY_TOKEN_FIELD] == tok


def test_plant_url_embeds_token_and_is_recognized(tmp_path):
    c = _canary(tmp_path)
    tok, url = c.plant_url("swagger-trap/apikey", "http://honeypot:18007", now=0.0)
    assert tok in url
    path = url.split("18007", 1)[1]
    hit = c.recognize({"path": path}, now=1.0)
    assert hit is not None
    assert hit[CANARY_TOKEN_FIELD] == tok


def test_registry_persists_across_instances(tmp_path):
    path = str(tmp_path / "canary.json")
    c1 = canary.Canary(path)
    tok = c1.issue("leaky-env/.env", window=3, ttl=3600, now=0.0)
    c2 = canary.Canary(path)
    assert c2.lookup(tok) is not None
    hit = c2.recognize({"path": f"/x/{tok}"}, now=1.0, active_window=3)
    assert hit is not None and hit["in_window"] is True
