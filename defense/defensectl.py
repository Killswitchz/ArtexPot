"""defensectl: the operator CLI over the defense state the aggregator writes.

Read-only reporting (``status``, ``actors``, ``feed``, ``explain``) plus one mutating command
(``rotate``). Mirrors c2/c2ctl.py's argparse + ``set_defaults`` dispatch. Runtime is stdlib only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from typing import Any

from defense import config as config_mod
from defense import rotation
from defense.feed import Feed


def _load_actors(cfg: Any) -> dict[str, dict[str, Any]]:
    path = os.path.join(cfg.state_dir, "aggregator_state.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, ValueError):
        return {}
    actors = data.get("actors") if isinstance(data, dict) else None
    return actors if isinstance(actors, dict) else {}


def _load_decisions(cfg: Any) -> list[dict[str, Any]]:
    try:
        with open(cfg.decisions_path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        return []
    out: list[dict[str, Any]] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            out.append(record)
    return out


def cmd_status(cfg: Any) -> str:
    actors = _load_actors(cfg)
    by_class = Counter(str(a.get("cls", "unknown")) for a in actors.values())
    by_decision = Counter(str(a.get("decision", "observed")) for a in actors.values())
    lines = [f"actors: {len(actors)}"]
    lines.append("by_class: " + ", ".join(f"{k}={v}" for k, v in sorted(by_class.items())))
    lines.append("by_decision: " + ", ".join(f"{k}={v}" for k, v in sorted(by_decision.items())))
    return "\n".join(lines)


def cmd_actors(cfg: Any, cls: str | None = None) -> str:
    actors = _load_actors(cfg)
    rows: list[str] = []
    for src, actor in sorted(actors.items()):
        if cls is not None and actor.get("cls") != cls:
            continue
        signals = ",".join(actor.get("signals") or [])
        rows.append(f"{src}\t{actor.get('cls', 'unknown')}\t{actor.get('decision', 'observed')}\t{signals}")
    return "\n".join(rows)


def cmd_feed(cfg: Any, fmt: str = "blocklist") -> str:
    feed = Feed(cfg)
    if fmt == "blocklist":
        return "\n".join(entry["ip"] for entry in feed.active_entries())
    return feed.render(fmt)


def cmd_explain(cfg: Any, ip: str) -> str:
    actor = _load_actors(cfg).get(ip)
    history = [d for d in _load_decisions(cfg) if d.get("src") == ip]
    lines = [f"ip: {ip}"]
    if actor is not None:
        lines.append(f"class: {actor.get('cls', 'unknown')}  decision: {actor.get('decision', 'observed')}")
        lines.append("signals: " + ",".join(actor.get("signals") or []))
    else:
        lines.append("(no actor state)")
    lines.append("decision history:")
    for decision in history:
        lines.append(f"  {decision.get('ts')}  {decision.get('state')}  ({decision.get('reason', '')})")
    return "\n".join(lines)


def cmd_rotate(cfg: Any, now: float | None = None) -> str:
    now = time.time() if now is None else now
    manifest = rotation.plan_rotation(now)
    rotation.apply(manifest, cfg.rotation_manifest)
    return f"rotated: window={manifest['window']} strategy={manifest['strategy']}"


def main(argv: list[str] | None = None, cfg: Any = None, out: Any = None) -> int:
    parser = argparse.ArgumentParser(prog="defensectl", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status").set_defaults(func=lambda a, c: cmd_status(c))
    actors = sub.add_parser("actors")
    actors.add_argument("--class", dest="cls", default=None)
    actors.set_defaults(func=lambda a, c: cmd_actors(c, cls=a.cls))
    feed = sub.add_parser("feed")
    feed.add_argument("--format", dest="fmt", default="blocklist",
                      choices=["blocklist", "fail2ban", "nginx", "cloudflare", "azure"])
    feed.set_defaults(func=lambda a, c: cmd_feed(c, fmt=a.fmt))
    explain = sub.add_parser("explain")
    explain.add_argument("ip")
    explain.set_defaults(func=lambda a, c: cmd_explain(c, a.ip))
    sub.add_parser("rotate").set_defaults(func=lambda a, c: cmd_rotate(c))

    args = parser.parse_args(argv)
    resolved = cfg if cfg is not None else config_mod.load()
    print(args.func(args, resolved), file=out or sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
