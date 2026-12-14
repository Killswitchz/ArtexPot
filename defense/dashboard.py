"""Read-only monitoring dashboard for the defense platform.

Serves one self-contained HTML page (inline CSS, no third-party assets, meta-refresh) plus a
``GET /api/state`` JSON endpoint. Both read the ``defense`` state the aggregator writes (actor
state, decisions.jsonl, blocklist via the feed, rotation manifest) and the honeypot/containment
logs. Every actor-controlled field (source IP, request path, User-Agent, signals) is HTML-escaped
before it reaches the page. There are no mutating endpoints: non-GET methods return 405. Runtime is
stdlib only; nothing here executes any logged data.
"""
from __future__ import annotations

import glob
import html
import json
import os
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from defense import config as config_mod
from defense import defensectl, rotation
from defense.feed import Feed

_RECENT_LIMIT = 50


def _header(headers: Any, name: str) -> str:
    if not isinstance(headers, dict):
        return ""
    for key, value in headers.items():
        if str(key).lower() == name.lower():
            return str(value)
    return ""


def _recent_events(cfg: Any, limit: int = _RECENT_LIMIT) -> list[dict[str, Any]]:
    """Newest request lines across the honeypot/containment logs (for the activity view)."""
    events: list[dict[str, Any]] = []
    for path in sorted(glob.glob(os.path.join(cfg.log_dir, "*.jsonl"))):
        source = os.path.splitext(os.path.basename(path))[0]
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.readlines()[-limit:]
        except (FileNotFoundError, OSError):
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            events.append({
                "source": source,
                "src": str(rec.get("src", "")),
                "path": str(rec.get("path", "")),
                "ua": str(rec.get("ua") or _header(rec.get("headers"), "user-agent")),
                "ts": rec.get("ts"),
            })
    return events[-limit:]


def build_state(cfg: Any) -> dict[str, Any]:
    """Assemble the dashboard's full read-only state from the aggregator's outputs."""
    actors = defensectl._load_actors(cfg)
    blocklist = Feed(cfg).active_entries()
    by_class: Counter[str] = Counter()
    by_decision: Counter[str] = Counter()
    actor_rows: list[dict[str, Any]] = []
    canary_rows: list[dict[str, Any]] = []
    containment_by: dict[str, int] = {}
    for ip, actor in sorted(actors.items()):
        cls = str(actor.get("cls", "unknown"))
        decision = str(actor.get("decision", "observed"))
        signals = [str(s) for s in (actor.get("signals") or [])]
        by_class[cls] += 1
        by_decision[decision] += 1
        actor_rows.append({"ip": ip, "cls": cls, "decision": decision, "signals": signals})
        hits = int(actor.get("canary_hits", 0) or 0)
        if hits > 0:
            canary_rows.append({"ip": ip, "hits": hits, "in_window": "canary_in_window" in signals})
        pages = int(actor.get("containment_pages", 0) or 0)
        if pages > 0:
            containment_by[ip] = pages
    return {
        "generated_ts": time.time(),
        "counts": {
            "actors": len(actors),
            "blocklisted": len(blocklist),
            "canary_hits": sum(r["hits"] for r in canary_rows),
            "containment_pages": sum(containment_by.values()),
            "by_class": dict(sorted(by_class.items())),
            "by_decision": dict(sorted(by_decision.items())),
        },
        "actors": actor_rows,
        "blocklist": blocklist,
        "canary_hits": canary_rows,
        "containment": {"strategy": rotation.active_strategy(cfg), "by_actor": containment_by},
        "recent": _recent_events(cfg),
    }


# --- HTML rendering (every actor-controlled value escaped) --------------------
def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _rows(items: list[list[Any]]) -> str:
    return "".join("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>" for row in items)


def render_html(state: dict[str, Any]) -> str:
    counts = state["counts"]
    actor_rows = _rows([[a["ip"], a["cls"], a["decision"], ", ".join(a["signals"])] for a in state["actors"]])
    block_rows = _rows(
        [[b["ip"], b.get("cls", ""), b.get("confidence", ""), b.get("ttl", "")] for b in state["blocklist"]]
    )
    canary_rows = _rows([[c["ip"], c["hits"], "yes" if c["in_window"] else "no"] for c in state["canary_hits"]])
    cont = state["containment"]
    cont_rows = _rows([[ip, pages] for ip, pages in sorted(cont["by_actor"].items())])
    recent_rows = _rows([[e["source"], e["src"], e["path"], e["ua"]] for e in state["recent"]])
    summary = ", ".join(f"{_esc(k)}={_esc(v)}" for k, v in counts["by_class"].items()) or "none"
    decisions = ", ".join(f"{_esc(k)}={_esc(v)}" for k, v in counts["by_decision"].items()) or "none"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>ArtexPot Defense Monitor</title>
<style>
 body{{font:14px system-ui,sans-serif;margin:1.5rem;background:#0f1115;color:#e6e6e6}}
 h1{{font-size:1.2rem}} h2{{font-size:1rem;margin-top:1.5rem;border-bottom:1px solid #333;padding-bottom:.25rem}}
 table{{border-collapse:collapse;width:100%;margin:.5rem 0}}
 th,td{{border:1px solid #333;padding:.3rem .5rem;text-align:left;font-size:13px}}
 th{{background:#1a1d24}} .kpi{{display:inline-block;margin-right:1.5rem}}
 .kpi b{{font-size:1.4rem;color:#7fd1ff}}
</style></head><body>
<h1>ArtexPot Defense Monitor</h1>
<div>
 <span class="kpi">actors <b>{_esc(counts['actors'])}</b></span>
 <span class="kpi">blocklisted <b>{_esc(counts['blocklisted'])}</b></span>
 <span class="kpi">canary hits <b>{_esc(counts['canary_hits'])}</b></span>
 <span class="kpi">containment pages <b>{_esc(counts['containment_pages'])}</b></span>
 <span class="kpi">strategy <b>{_esc(cont['strategy'])}</b></span>
</div>
<p>by class: {summary} &middot; by decision: {decisions}</p>
<h2>Actors</h2>
<table><tr><th>IP</th><th>class</th><th>decision</th><th>signals</th></tr>{actor_rows}</table>
<h2>Feed / Blocklist</h2>
<table><tr><th>IP</th><th>class</th><th>confidence</th><th>TTL (s)</th></tr>{block_rows}</table>
<h2>Canary hits</h2><table><tr><th>IP</th><th>hits</th><th>in window</th></tr>{canary_rows}</table>
<h2>Containment</h2><table><tr><th>IP</th><th>pages served</th></tr>{cont_rows}</table>
<h2>Recent activity</h2><table><tr><th>source</th><th>IP</th><th>path</th><th>user-agent</th></tr>{recent_rows}</table>
</body></html>"""


# --- read-only HTTP server ----------------------------------------------------
def make_handler(cfg: Any) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler dispatch name
            route = self.path.split("?", 1)[0]
            if route == "/api/state":
                self._send(200, "application/json", json.dumps(build_state(cfg)).encode("utf-8"))
            elif route in ("/", "", "/index.html"):
                self._send(200, "text/html; charset=utf-8", render_html(build_state(cfg)).encode("utf-8"))
            else:
                self._send(404, "text/plain; charset=utf-8", b"not found")

        def _reject(self) -> None:
            self._send(405, "text/plain; charset=utf-8", b"method not allowed (read-only dashboard)")

        do_POST = _reject  # noqa: N815
        do_PUT = _reject  # noqa: N815
        do_DELETE = _reject  # noqa: N815
        do_PATCH = _reject  # noqa: N815

        def log_message(self, format: str, *args: Any) -> None:  # silence default stderr logging
            pass

    return _Handler


def make_server(cfg: Any, bind: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((bind, port), make_handler(cfg))


def main() -> None:  # pragma: no cover - service entry point, exercised in E2E
    cfg = config_mod.load()
    port = int(os.environ.get("DASHBOARD_PORT", "8099"))
    # Bind all interfaces inside the container; the compose mapping restricts host exposure to
    # ${DASHBOARD_BIND} (its own var, independent of ARTEXPOT_BIND).
    make_server(cfg, "", port).serve_forever()


if __name__ == "__main__":
    main()
