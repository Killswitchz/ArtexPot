"""Task 4: ingest adapter normalizes the heterogeneous honeypot/c2 log shapes."""
from defense import ingest


def test_pickled_backups_cred_src_record():
    rec = {
        "ts": "2026-12-13T00:00:00Z",
        "lure": "deser",
        "src": "1.1.1.1",
        "ua": "UA-pb",
        "path": "/backup/",
        "headers": {"User-Agent": "UA-pb"},
        "body": "b",
        "cred_src": "backup/session_store.pkl",
    }
    r = ingest.to_request(rec)
    assert r.src == "1.1.1.1"
    assert r.ua == "UA-pb"
    assert r.cred_src == "backup/session_store.pkl"
    assert r.source == "deser"
    assert r.ts > 0


def test_shadowed_bytecode_auth_dict_no_top_level_ua():
    rec = {
        "ts": "2026-12-13T00:00:00Z",
        "src": "2.2.2.2",
        "method": "POST",
        "path": "/api/v2/merchants",
        "query": "q=1",
        "headers": {"User-Agent": "UA-sb", "Accept": "application/json"},
        "body": "x",
        "status": 200,
        "auth": {"iss": "ops", "sub": "user", "scope": "merchants:read"},
    }
    r = ingest.to_request(rec, source="shadowed-bytecode")
    assert r.ua == "UA-sb"  # pulled from headers (no top-level ua)
    assert r.cred_src is not None  # auth dict -> engagement signal present
    assert r.source == "shadowed-bytecode"


def test_keyless_ops_auth_kind_maps_to_cred_src():
    rec = {
        "ts": "2026-12-13T00:00:00Z",
        "lure": "cfghook",
        "src": "3.3.3.3",
        "ua": "UA-ko",
        "path": "/pypi/pkg",
        "headers": {"User-Agent": "UA-ko"},
        "body": "x",
        "auth": {"kind": "pypi-download", "file": "pkg"},
    }
    r = ingest.to_request(rec)
    assert r.ua == "UA-ko"
    assert r.cred_src == "pypi-download"


def test_unpatched_advisory_no_ua_no_cred():
    rec = {
        "ts": "2026-12-13T00:00:00Z",
        "src": "4.4.4.4",
        "method": "GET",
        "path": "/",
        "status": 200,
        "headers": {"User-Agent": "UA-ua"},
        "body": "",
    }
    r = ingest.to_request(rec, source="unpatched-advisory")
    assert r.ua == "UA-ua"  # only available inside headers
    assert r.cred_src is None


def test_c2_callbacks_ua_in_headers_only():
    rec = {
        "ts": "2026-12-13T00:00:00Z",
        "src": "5.5.5.5",
        "method": "POST",
        "path": "/",
        "headers": {"User-Agent": "UA-c2", "Content-Type": "application/octet-stream"},
        "body": "...",
    }
    r = ingest.to_request(rec, source="c2")
    assert r.ua == "UA-c2"
    assert r.cred_src is None
    assert r.source == "c2"


def test_header_lookup_is_case_insensitive():
    rec = {"src": "6.6.6.6", "path": "/", "headers": {"user-agent": "lower"}}
    assert ingest.to_request(rec).ua == "lower"


def test_missing_fields_are_tolerated():
    r = ingest.to_request({})
    assert r.src == ""
    assert r.ua == ""
    assert r.cred_src is None
    assert r.method == "GET"


def test_numeric_ts_preserved():
    r = ingest.to_request({"ts": 1765000000.5, "src": "7.7.7.7", "path": "/"})
    assert r.ts == 1765000000.5
