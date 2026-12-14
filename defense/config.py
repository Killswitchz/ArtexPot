"""Resolve runtime paths and addressing for the defense package.

Precedence: built-in default < defense/config.json < environment variable.
Paths are injectable (``config_path``, ``env``) so tests are deterministic.
Addressing helpers come from the repo's ``common/hpenv.py`` via a sys.path insert,
mirroring honeypots/pickled-backups/server.py:26-29. Runtime is stdlib only.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from typing import Any

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_HERE)
_DEFAULT_CONFIG_JSON = os.path.join(_HERE, "config.json")

# key -> built-in default. None means "derive from another key below".
_DEFAULTS: dict[str, str | None] = {
    "log_dir": "/var/log/artexpot",
    "state_dir": "/defense",
    "feed_dir": None,  # defaults to state_dir
    "c2_callbacks": "/state/callbacks.jsonl",
    "dashboard_bind": "127.0.0.1",
    "bind": "127.0.0.1",
    "rotation_manifest": None,  # defaults to <state_dir>/rotation.json
    "decisions_path": None,  # defaults to <state_dir>/decisions.jsonl
    "blocklist_path": None,  # defaults to <feed_dir>/blocklist.txt
    "canary_registry": None,  # defaults to <state_dir>/canary.json
}

# key -> environment variable that overrides it.
_ENV: dict[str, str] = {
    "log_dir": "ARTEXPOT_LOG_DIR",
    "state_dir": "DEFENSE_STATE_DIR",
    "feed_dir": "DEFENSE_FEED_DIR",
    "c2_callbacks": "C2_CALLBACKS",
    "dashboard_bind": "DASHBOARD_BIND",
    "bind": "ARTEXPOT_BIND",
    "rotation_manifest": "DEFENSE_ROTATION_MANIFEST",
    "decisions_path": "DEFENSE_DECISIONS",
    "blocklist_path": "DEFENSE_BLOCKLIST",
    "canary_registry": "DEFENSE_CANARY_REGISTRY",
}


@dataclass
class Config:
    log_dir: str  # honeypot + containment JSONL logs
    state_dir: str  # defense state (actor state, canary registry, rotation manifest)
    feed_dir: str  # exported feed artifacts (blocklist + rendered formats)
    c2_callbacks: str  # optional c2 request log (present only under --profile offensive)
    dashboard_bind: str  # dashboard bind, independent of ARTEXPOT_BIND (default loopback)
    bind: str  # ARTEXPOT_BIND: interface honeypots/containment publish on
    rotation_manifest: str
    decisions_path: str
    blocklist_path: str
    canary_registry: str


def load(config_path: str | None = None, env: dict[str, str] | None = None) -> Config:
    """Resolve a Config honoring default < json < env precedence."""
    if env is None:
        env = dict(os.environ)
    raw: dict[str, str | None] = dict(_DEFAULTS)

    # config.json beats defaults
    path = config_path if config_path is not None else env.get("DEFENSE_CONFIG", _DEFAULT_CONFIG_JSON)
    if path and os.path.isfile(path):
        with open(path) as fh:
            data: dict[str, Any] = json.load(fh)
        for key, value in data.items():
            if key in raw and value is not None:
                raw[key] = str(value)

    # env beats json
    for key, env_name in _ENV.items():
        value = env.get(env_name)
        if value:
            raw[key] = value

    state_dir = raw["state_dir"] or "/defense"
    feed_dir = raw["feed_dir"] or state_dir
    return Config(
        log_dir=raw["log_dir"] or "/var/log/artexpot",
        state_dir=state_dir,
        feed_dir=feed_dir,
        c2_callbacks=raw["c2_callbacks"] or "/state/callbacks.jsonl",
        dashboard_bind=raw["dashboard_bind"] or "127.0.0.1",
        bind=raw["bind"] or "127.0.0.1",
        rotation_manifest=raw["rotation_manifest"] or os.path.join(state_dir, "rotation.json"),
        decisions_path=raw["decisions_path"] or os.path.join(state_dir, "decisions.jsonl"),
        blocklist_path=raw["blocklist_path"] or os.path.join(feed_dir, "blocklist.txt"),
        canary_registry=raw["canary_registry"] or os.path.join(state_dir, "canary.json"),
    )


def load_hpenv() -> Any:
    """Import the repo's addressing helpers (common/hpenv.py) via a sys.path insert,
    mirroring honeypots/pickled-backups/server.py:26-29. Returns the hpenv module."""
    import importlib

    common_dir = os.path.join(_REPO_ROOT, "common")
    if common_dir not in sys.path:
        sys.path.insert(0, common_dir)
    return importlib.import_module("hpenv")
