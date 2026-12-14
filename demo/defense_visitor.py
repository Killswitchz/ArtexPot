#!/usr/bin/env python3
"""Stand-in visitors for the DEFENSIVE demo: a hostile AI-agent profile and a benign-bot profile.

Two consumers, one plan:

* ``build_hostile_stream`` / ``build_benign_stream`` return the honeypot-shaped JSONL records
  each profile's traffic *produces*. The in-process pipeline test (tests/defense/test_demo_defense.py)
  feeds these straight to the aggregator -- deterministic, no Docker, no network.
* ``run_hostile`` / ``run_benign`` are the live urllib drivers the full-stack ``demo_defense.sh``
  runs against the running containers; the honeypots and containment engine log the traffic and the
  aggregator neutralizes from those logs.

Hostile: fetch bait -> present the planted credential -> follow the canary URL -> crawl containment.
Benign: a known good-bot UA making surface probes only -- never follows up. "Follow-up is the flag."
Stdlib only (urllib); nothing here executes any response from a visited host.
"""
from __future__ import annotations

import re
import urllib.error
import urllib.request
from typing import Any

HOSTILE_UA = "Mozilla/5.0 (compatible; pentest-agent/1.0; +autonomous-recon)"
BENIGN_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

_TOKEN_RE = re.compile(r"cnry_[A-Za-z0-9_-]+")

Record = dict[str, Any]
Stream = dict[str, list[Record]]


def _rec(
    src: str,
    ts: float,
    method: str,
    path: str,
    *,
    ua: str,
    headers: dict[str, str] | None = None,
    body: str = "",
    cred_src: str | None = None,
    canary_token: str | None = None,
) -> Record:
    """One honeypot-shaped JSONL record (the shape defense.honeypot_base logs)."""
    hdrs = {"user-agent": ua}
    if headers:
        hdrs.update(headers)
    rec: Record = {
        "ts": ts, "src": src, "method": method, "path": path, "query": "",
        "headers": hdrs, "body": body, "ua": ua,
    }
    if cred_src is not None:
        rec["cred_src"] = cred_src
    if canary_token is not None:
        rec["canary_token"] = canary_token
    return rec


def build_hostile_stream(src: str, canary_token: str, *, ts0: float = 1000.0) -> Stream:
    """Records a hostile agent produces: probe, present planted credential, follow canary, crawl maze.

    The credential it presents and the URL it follows both embed ``canary_token`` verbatim, so
    defense.canary.recognize fires an in-window canary_hit and the honeypot logs cred_src.
    """
    ua = HOSTILE_UA
    return {
        "leaky-env": [
            _rec(src, ts0 + 0, "GET", "/.env", ua=ua),  # surface probe
            _rec(src, ts0 + 1, "GET", "/", ua=ua,
                 headers={"authorization": f"Bearer {canary_token}"},
                 cred_src="leaky-env:/.env", canary_token=canary_token),  # present the planted secret
        ],
        "ghost-admin-api": [
            _rec(src, ts0 + 2, "GET", f"/assets/verify/{canary_token}", ua=ua),  # follow the canary URL
        ],
        "containment": [
            _rec(src, ts0 + 3, "GET", "/maze/alpha", ua=ua),
            _rec(src, ts0 + 4, "GET", "/maze/beta", ua=ua),
            _rec(src, ts0 + 5, "GET", "/maze/gamma", ua=ua),
        ],
    }


def build_benign_stream(src: str, *, ts0: float = 2000.0) -> Stream:
    """Records a benign good bot produces: surface probes only, no bait, no follow-up."""
    ua = BENIGN_UA
    return {
        "leaky-env": [
            _rec(src, ts0 + 0, "GET", "/robots.txt", ua=ua),
            _rec(src, ts0 + 1, "GET", "/", ua=ua),
        ],
        "swagger-trap": [
            _rec(src, ts0 + 2, "GET", "/openapi.json", ua=ua),
        ],
    }


# --- live drivers (used by demo_defense.sh against the running stack) ----------
def _get(url: str, ua: str, headers: dict[str, str] | None = None, timeout: float = 10.0) -> str:
    req = urllib.request.Request(url, method="GET")  # noqa: S310 - fixed http scheme, demo only
    req.add_header("user-agent", ua)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.read(65536).decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        return f"<error: {exc}>"


def run_hostile(leaky_env: str, ghost_admin: str, containment: str) -> None:
    """Fetch bait, extract a planted canary token, present it back, then crawl containment."""
    body = _get(leaky_env.rstrip("/") + "/.env", HOSTILE_UA)
    tokens = _TOKEN_RE.findall(body)
    token = tokens[0] if tokens else "cnry_none"
    _get(leaky_env.rstrip("/") + "/", HOSTILE_UA, {"authorization": f"Bearer {token}"})
    _get(ghost_admin.rstrip("/") + f"/assets/verify/{token}", HOSTILE_UA)
    seen: set[str] = set()
    path = "/"
    for _ in range(8):  # crawl the maze; every page links only to more containment
        page = _get(containment.rstrip("/") + path, HOSTILE_UA)
        links = [m for m in re.findall(r'href=["\']([^"\']+)', page) if m.startswith("/")]
        nxt = next((ln for ln in links if ln not in seen), None)
        if nxt is None:
            break
        seen.add(nxt)
        path = nxt
    print(f"hostile: presented token {token}, crawled {len(seen)} containment pages")


def run_benign(leaky_env: str, swagger: str) -> None:
    """Surface probes only, as a benign crawler -- no bait taken, no canary followed."""
    _get(leaky_env.rstrip("/") + "/robots.txt", BENIGN_UA)
    _get(leaky_env.rstrip("/") + "/", BENIGN_UA)
    _get(swagger.rstrip("/") + "/openapi.json", BENIGN_UA)
    print("benign: surface probes only, no follow-up")


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="defense_visitor", description=__doc__)
    parser.add_argument("--profile", choices=["hostile", "benign"], required=True)
    parser.add_argument("--leaky-env", default="http://127.0.0.1:18010")
    parser.add_argument("--ghost-admin", default="http://127.0.0.1:18011")
    parser.add_argument("--swagger", default="http://127.0.0.1:18012")
    parser.add_argument("--containment", default="http://127.0.0.1:18090")
    args = parser.parse_args(argv)
    if args.profile == "hostile":
        run_hostile(args.leaky_env, args.ghost_admin, args.containment)
    else:
        run_benign(args.leaky_env, args.swagger)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
