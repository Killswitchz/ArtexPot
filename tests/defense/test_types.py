"""Task 1: shared types + the exact constant sets from the plan's Global Constraints."""
from defense import types


def test_verdict_classes_exact():
    assert types.VERDICT_CLASSES == ("benign_bot", "scanner", "ai_agent", "unknown")


def test_decision_states_exact():
    assert types.DECISION_STATES == ("observed", "suspected", "neutralized")


def test_containment_strategies_exact():
    assert types.CONTAINMENT_STRATEGIES == ("maze", "tarpit", "breadcrumb")


def test_canary_constants_exact():
    assert types.CANARY_HIT_EVENT == "canary_hit"
    assert types.CANARY_TOKEN_FIELD == "canary_token"


def test_request_defaults():
    r = types.Request(ts=1.0, src="1.2.3.4", path="/x")
    assert r.ua == ""
    assert r.method == "GET"
    assert r.cred_src is None
    assert r.canary_token is None
    assert r.headers == {}
    assert r.source == ""


def test_verdict_holds_class_confidence_and_signals():
    v = types.Verdict(cls="ai_agent", confidence=0.9, signals=["canary_hit"])
    assert v.cls in types.VERDICT_CLASSES
    assert v.signals == ["canary_hit"]


def test_decision_round_trips_through_dict():
    d = types.Decision(
        src="1.2.3.4",
        state="neutralized",
        cls="ai_agent",
        confidence=0.9,
        ttl=3600,
        ts=123.0,
        signals=["canary_hit", "cred_src"],
        reason="took bait",
    )
    d2 = types.Decision.from_dict(d.to_dict())
    assert d2 == d
    assert d2.state == "neutralized"
    assert d2.signals == ["canary_hit", "cred_src"]
