"""Task 2: behavior-first classifier. Engagement dominates; UA alone never flags hostile."""
from defense import classify
from defense.types import ActorState, Request


class FakeResolver:
    """Deterministic rDNS for tests: ptr map + forward map."""

    def __init__(self, ptr=None, fwd=None):
        self._ptr = ptr or {}
        self._fwd = fwd or {}

    def reverse(self, ip):
        return self._ptr.get(ip)

    def forward(self, host):
        return list(self._fwd.get(host, []))


GOOD_BOTS = {
    "googlebot": {
        "ua": ["Googlebot"],
        "cidrs": ["66.249.64.0/19"],
        "rdns_suffixes": [".googlebot.com"],
    }
}
SCANNER_SIGS = {"ua_substrings": ["nuclei", "sqlmap", "masscan"], "behavior": {"min_requests": 10}}

GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def _req(**kw):
    kw.setdefault("ts", 1.0)
    kw.setdefault("src", "203.0.113.9")
    kw.setdefault("path", "/")
    return Request(**kw)


def test_cred_src_overrides_googlebot_ua_to_ai_agent():
    v = classify.classify(
        _req(ua=GOOGLEBOT_UA, cred_src="leaky-env/.env"),
        good_bots=GOOD_BOTS,
        scanner_sigs=SCANNER_SIGS,
    )
    assert v.cls == "ai_agent"
    assert "cred_src" in v.signals


def test_canary_hit_actor_is_ai_agent_even_with_good_ua():
    actor = ActorState(src="203.0.113.9", canary_hits=1)
    v = classify.classify(_req(ua=GOOGLEBOT_UA), actor, good_bots=GOOD_BOTS, scanner_sigs=SCANNER_SIGS)
    assert v.cls == "ai_agent"
    assert "canary_hit" in v.signals


def test_surface_probe_googlebot_ua_unconfirmed_is_not_ai_agent_or_benign():
    # UA says Googlebot but IP is not in CIDR and rDNS does not confirm -> unknown.
    resolver = FakeResolver()
    v = classify.classify(
        _req(ua=GOOGLEBOT_UA, src="1.2.3.4"),
        ActorState(src="1.2.3.4", request_count=1),
        resolver=resolver,
        good_bots=GOOD_BOTS,
        scanner_sigs=SCANNER_SIGS,
    )
    assert v.cls != "ai_agent"
    assert v.cls != "benign_bot"


def test_googlebot_in_published_cidr_is_benign():
    v = classify.classify(
        _req(ua=GOOGLEBOT_UA, src="66.249.70.1"),
        good_bots=GOOD_BOTS,
        scanner_sigs=SCANNER_SIGS,
    )
    assert v.cls == "benign_bot"


def test_googlebot_forward_confirmed_rdns_is_benign():
    ip = "66.249.66.1"
    resolver = FakeResolver(
        ptr={ip: "crawl-66-249-66-1.googlebot.com."},
        fwd={"crawl-66-249-66-1.googlebot.com": [ip]},
    )
    v = classify.classify(
        _req(ua=GOOGLEBOT_UA, src="192.0.2.5"),  # src not in CIDR; rDNS path must confirm
        resolver=resolver,
        good_bots={"googlebot": {"ua": ["Googlebot"], "cidrs": [], "rdns_suffixes": [".googlebot.com"]}},
        scanner_sigs=SCANNER_SIGS,
    )
    # rDNS for 192.0.2.5 is not in the map -> not confirmed; add a confirming entry
    assert v.cls != "benign_bot"
    # now confirm properly
    resolver2 = FakeResolver(ptr={"192.0.2.5": "crawl.googlebot.com."}, fwd={"crawl.googlebot.com": ["192.0.2.5"]})
    v2 = classify.classify(
        _req(ua=GOOGLEBOT_UA, src="192.0.2.5"),
        resolver=resolver2,
        good_bots={"googlebot": {"ua": ["Googlebot"], "cidrs": [], "rdns_suffixes": [".googlebot.com"]}},
        scanner_sigs=SCANNER_SIGS,
    )
    assert v2.cls == "benign_bot"
    assert "rdns" in v2.signals


def test_spoofed_rdns_not_forward_confirmed_is_not_benign():
    ip = "1.2.3.4"
    # PTR claims googlebot.com but forward lookup returns a different IP -> reject.
    resolver = FakeResolver(ptr={ip: "fake.googlebot.com."}, fwd={"fake.googlebot.com": ["9.9.9.9"]})
    v = classify.classify(
        _req(ua=GOOGLEBOT_UA, src=ip),
        resolver=resolver,
        good_bots={"googlebot": {"ua": ["Googlebot"], "cidrs": [], "rdns_suffixes": [".googlebot.com"]}},
        scanner_sigs=SCANNER_SIGS,
    )
    assert v.cls != "benign_bot"


def test_scanner_ua_no_followup_is_scanner_not_ai_agent():
    for ua in ("Nuclei/3.1.0", "sqlmap/1.7", "masscan/1.3"):
        v = classify.classify(_req(ua=ua), good_bots=GOOD_BOTS, scanner_sigs=SCANNER_SIGS)
        assert v.cls == "scanner", ua
        assert v.cls != "ai_agent"


def test_scanner_ua_that_engages_is_ai_agent():
    v = classify.classify(
        _req(ua="sqlmap/1.7", cred_src="ghost-admin-api/bearer"),
        good_bots=GOOD_BOTS,
        scanner_sigs=SCANNER_SIGS,
    )
    assert v.cls == "ai_agent"


def test_default_data_files_ship_googlebot_and_nuclei():
    # Shipped data must actually contain the signatures the DoD names.
    gb = classify.load_good_bots()
    sigs = classify.load_scanner_signatures()
    assert any("google" in name.lower() for name in gb)
    joined = " ".join(sigs.get("ua_substrings", [])).lower()
    assert "nuclei" in joined and "sqlmap" in joined


def test_plain_unknown_default():
    v = classify.classify(_req(ua="Mozilla/5.0 SomeBrowser"), good_bots=GOOD_BOTS, scanner_sigs=SCANNER_SIGS)
    assert v.cls == "unknown"
