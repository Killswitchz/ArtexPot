"""Task 6: rotating containment engine -- maze/tarpit/breadcrumb, caps, budgets, canary."""
import json

from defense import canary as canary_mod
from defense import containment
from defense.containment import ContainmentEngine


class Capture:
    def __init__(self):
        self.status = None
        self.ctype = None
        self.chunks = []

    def start(self, status, ctype):
        self.status = status
        self.ctype = ctype

    def write(self, data):
        self.chunks.append(bytes(data))

    @property
    def body(self):
        return b"".join(self.chunks)


class SleepSpy:
    def __init__(self):
        self.calls = 0

    def __call__(self, _seconds):
        self.calls += 1


def _engine(tmp_path, **kw):
    canary = canary_mod.Canary(str(tmp_path / "canary.json"))
    kw.setdefault("log_path", str(tmp_path / "containment.jsonl"))
    return ContainmentEngine(canary, **kw)


# --- pure plan layer ---------------------------------------------------------

def test_maze_plan_is_byte_identical_on_rebuild():
    a = containment.plan("/portal/x", "maze", "cnry_tok")
    b = containment.plan("/portal/x", "maze", "cnry_tok")
    assert a.body() == b.body()
    assert a.body() != containment.plan("/portal/y", "maze", "cnry_tok").body()


def test_maze_links_are_all_internal_containment_paths():
    p = containment.plan("/portal/x", "maze", "cnry_tok")
    assert p.links  # maze always offers onward links
    for href in p.links:
        assert href.startswith("/")  # root-relative: another containment path
        assert "://" not in href  # never an external or real-app URL
    assert b"://" not in p.body()


def test_page_chunks_are_small_and_bounded():
    p = containment.plan("/portal/x", "maze", "cnry_tok")
    chunks = list(p.chunks())
    assert all(len(c) <= 1024 for c in chunks)  # O(1): never materialize a giant page
    assert 0 < len(p.body()) <= containment.MAX_BYTES


def test_breadcrumb_fakes_progress_without_real_credential():
    p = containment.plan("/vault/x", "breadcrumb", "cnry_tok", access_level=4)
    body = p.body()
    assert b"access_level" in body
    assert b"cnry_tok" in body  # the only "credential" is the inert canary token
    assert b"://" not in body
    for href in p.links:
        assert href.startswith("/")


def test_terminal_plan_has_no_links_or_token():
    p = containment.terminal_plan("maze", "budget")
    assert p.terminal is True
    assert p.reason == "budget"
    assert p.links == []
    assert p.canary_token is None


# --- engine orchestration ----------------------------------------------------

def test_default_strategy_is_maze(tmp_path):
    engine = _engine(tmp_path)
    cap = Capture()
    rec = engine.serve("/portal/a", "9.9.9.9", start_response=cap.start, write=cap.write, now=100.0)
    assert rec["strategy"] == "maze"
    assert rec["terminal"] is False
    assert cap.status == 200


def test_strategy_provider_switches_served_behavior(tmp_path):
    holder = {"s": "maze"}
    engine = _engine(tmp_path, strategy_provider=lambda: holder["s"])
    for strategy in ("maze", "tarpit", "breadcrumb"):
        holder["s"] = strategy
        cap = Capture()
        spy = SleepSpy()
        rec = engine.serve("/p/" + strategy, "1.2.3.4", start_response=cap.start, write=cap.write,
                           now=100.0, sleeper=spy)
        assert rec["strategy"] == strategy
        if strategy == "tarpit":
            assert spy.calls > 0  # tarpit trickles with sleeps between chunks
            assert len(cap.body) <= containment.MAX_BYTES
        else:
            assert spy.calls == 0


def test_canary_token_is_embedded_registered_and_stable(tmp_path):
    canary = canary_mod.Canary(str(tmp_path / "canary.json"))
    engine = ContainmentEngine(canary, log_path=str(tmp_path / "c.jsonl"))
    cap1 = Capture()
    rec1 = engine.serve("/portal/a", "9.9.9.9", start_response=cap1.start, write=cap1.write, now=100.0)
    token = rec1["canary_token"]
    assert token and token.encode() in cap1.body
    assert canary.lookup(token) is not None  # registered, so a later hit is recognizable
    cap2 = Capture()
    rec2 = engine.serve("/portal/a", "9.9.9.9", start_response=cap2.start, write=cap2.write, now=101.0)
    assert rec2["canary_token"] == token  # stable per path -> byte-identical maze page
    assert cap2.body == cap1.body


def test_per_actor_page_budget_then_terminal_stub(tmp_path):
    engine = _engine(tmp_path, max_pages=3)
    results = []
    for i in range(4):
        cap = Capture()
        results.append(engine.serve(f"/p/{i}", "9.9.9.9", start_response=cap.start,
                                    write=cap.write, now=100.0 + i))
    assert [r["terminal"] for r in results] == [False, False, False, True]
    assert results[3]["reason"] == "budget"


def test_concurrency_cap_serves_terminal_without_pinning_a_thread(tmp_path):
    engine = _engine(tmp_path, max_concurrent=1, strategy_provider=lambda: "tarpit")
    assert engine.acquire_slot("holder") is True  # occupy the only global slot
    cap = Capture()
    spy = SleepSpy()
    rec = engine.serve("/p/a", "9.9.9.9", start_response=cap.start, write=cap.write, now=100.0, sleeper=spy)
    assert rec["terminal"] is True
    assert rec["reason"] == "concurrency"
    assert spy.calls == 0  # not pinned: terminal stub, no trickle sleeps
    engine.release_slot("holder")


def test_per_actor_concurrency_cap(tmp_path):
    engine = _engine(tmp_path, max_concurrent=10, per_actor_cap=1)
    assert engine.acquire_slot("9.9.9.9") is True
    cap = Capture()
    rec = engine.serve("/p/a", "9.9.9.9", start_response=cap.start, write=cap.write, now=100.0)
    assert rec["terminal"] is True
    assert rec["reason"] == "concurrency"
    engine.release_slot("9.9.9.9")


def test_containment_log_records_strategy_for_aggregator(tmp_path):
    log = tmp_path / "containment.jsonl"
    engine = _engine(tmp_path, log_path=str(log))
    cap = Capture()
    engine.serve("/portal/a", "9.9.9.9", start_response=cap.start, write=cap.write, now=100.0)
    rows = [json.loads(ln) for ln in log.read_text().splitlines() if ln.strip()]
    assert rows[0]["lure"] == "containment"  # ingest maps lure -> source for the aggregator
    assert rows[0]["strategy"] == "maze"
    assert rows[0]["src"] == "9.9.9.9"
