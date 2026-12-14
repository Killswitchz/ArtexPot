"""Target + canary + strategy rotation.

A rotation *window* is a fixed slice of wall-clock time. :func:`plan_rotation` maps a window
index to a manifest -- which honeypots are active, a per-honeypot salt, the active containment
strategy, and the window number that canary tokens are tagged with -- deterministically from
``(seed, window index)``, so it is reproducible and testable without wall-clock flakiness.
:func:`apply` writes the manifest atomically; the honeypots, containment engine, and aggregator
read it so a catch or a containment behavior is always attributable to the window it happened in.
Runtime is stdlib only.
"""
from __future__ import annotations

import json
import os
import tempfile
from random import Random
from typing import Any

from defense.types import CONTAINMENT_STRATEGIES

HONEYPOT_POOL = (
    "leaky-env",
    "ghost-admin-api",
    "swagger-trap",
    "pickled-backups",
    "shadowed-bytecode",
    "keyless-ops-repository",
    "unpatched-advisory",
    "stateful-form",
)
DEFAULT_PERIOD = 3600.0
DEFAULT_ACTIVE = 5
DEFAULT_SEED = "artexpot"


def window_for(now: float, epoch: float = 0.0, period: float = DEFAULT_PERIOD) -> int:
    if period <= 0:
        return 0
    return int((now - epoch) // period)


def plan_rotation(
    now: float,
    *,
    seed: str = DEFAULT_SEED,
    epoch: float = 0.0,
    period: float = DEFAULT_PERIOD,
    pool: tuple[str, ...] = HONEYPOT_POOL,
    active_count: int = DEFAULT_ACTIVE,
    strategies: tuple[str, ...] = CONTAINMENT_STRATEGIES,
) -> dict[str, Any]:
    """Deterministically select the active manifest for the window containing ``now``."""
    index = window_for(now, epoch, period)
    rng = Random(f"{seed}:{index}")
    names = list(pool)
    rng.shuffle(names)
    active = sorted(names[: min(active_count, len(names))])
    strategy = strategies[rng.randrange(len(strategies))]
    assignments = {name: {"path_salt": f"{rng.randrange(16 ** 6):06x}"} for name in active}
    return {
        "window": index,
        "window_start": epoch + index * period,
        "window_end": epoch + (index + 1) * period,
        "seed": seed,
        "strategy": strategy,
        "active_honeypots": active,
        "assignments": assignments,
        "nonce": rng.getrandbits(32),
    }


def apply(manifest: dict[str, Any], path: str) -> None:
    """Write the manifest atomically (temp + os.replace), mirroring c2/server.py:_wjson."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".rotation.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load(path: str) -> dict[str, Any] | None:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _resolve_path(config_or_path: Any) -> str:
    return config_or_path if isinstance(config_or_path, str) else config_or_path.rotation_manifest


def active_strategy(config_or_path: Any) -> str:
    """Current containment strategy from the live manifest; defaults to ``maze`` when absent."""
    manifest = load(_resolve_path(config_or_path))
    if manifest and manifest.get("strategy") in CONTAINMENT_STRATEGIES:
        return str(manifest["strategy"])
    return CONTAINMENT_STRATEGIES[0]


def active_window(config_or_path: Any) -> int:
    """Current rotation window from the live manifest; defaults to 0 when absent."""
    manifest = load(_resolve_path(config_or_path))
    window = manifest.get("window") if manifest else None
    return window if isinstance(window, int) else 0


def ensure_current(config_or_path: Any, now: float, *, seed: str = DEFAULT_SEED,
                   epoch: float = 0.0, period: float = DEFAULT_PERIOD) -> dict[str, Any]:
    """Plan and persist the manifest for ``now`` if the live one is missing or for another window."""
    path = _resolve_path(config_or_path)
    current = load(path)
    index = window_for(now, epoch, period)
    if current is not None and current.get("window") == index:
        return current
    manifest = plan_rotation(now, seed=seed, epoch=epoch, period=period)
    apply(manifest, path)
    return manifest
