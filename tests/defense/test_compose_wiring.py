"""Task 10: compose wiring -- defensive default, offensive opt-in, aggregator can read logs.

Drives the real ``docker compose config`` (authoritative: expands anchors, merges the billing-sdk
include, applies profiles) and parses its JSON with the stdlib. Skips if docker is unavailable.
"""
import json
import os
import shutil
import subprocess

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_ENV = {**os.environ, "ARTEXPOT_HOST": "127.0.0.1"}

DEFENSIVE = {"aggregator", "containment", "leaky-env", "ghost-admin-api", "swagger-trap"}
OFFENSIVE = {"pickled-backups", "stateful-form", "shadowed-bytecode", "unpatched-advisory",
             "keyless-ops-repository", "c2", "billing-sdk"}

pytestmark = pytest.mark.skipif(shutil.which("docker") is None, reason="docker not available")


def _compose(*args):
    result = subprocess.run(
        ["docker", "compose", *args],
        cwd=_REPO, env=_ENV, capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, f"docker compose {args} failed:\n{result.stderr}"
    return result.stdout


def _services(profile=None):
    args = (["--profile", profile] if profile else []) + ["config", "--services"]
    return {line.strip() for line in _compose(*args).splitlines() if line.strip()}


def _full_config():
    return json.loads(_compose("--profile", "offensive", "config", "--format", "json"))["services"]


def test_default_profile_is_defensive_only():
    services = _services()
    assert DEFENSIVE <= services
    assert services & OFFENSIVE == set()  # offensive services absent without the profile


def test_offensive_profile_adds_the_rce_stack():
    services = _services(profile="offensive")
    assert DEFENSIVE <= services
    assert OFFENSIVE <= services


def test_defensive_services_bind_on_artexpot_bind():
    config = _full_config()
    for name in ("containment", "leaky-env", "ghost-admin-api", "swagger-trap"):
        ports = config[name].get("ports", [])
        assert ports, f"{name} should publish a port"
        assert all(p.get("host_ip") == "127.0.0.1" for p in ports), f"{name} must bind ARTEXPOT_BIND"


def test_aggregator_reads_logs_and_c2_state():
    volumes = _full_config()["aggregator"]["volumes"]
    targets = {v.get("target") for v in volumes}
    assert "/var/log/artexpot" in targets  # shared honeypot log volume
    state = [v for v in volumes if v.get("target") == "/state"]
    assert state and state[0].get("read_only") is True  # c2 callbacks, read-only


def test_offensive_services_carry_offensive_profile():
    config = _full_config()
    for name in OFFENSIVE:
        assert config[name].get("profiles") == ["offensive"], f"{name} must be offensive-gated"


def test_no_defensive_service_depends_on_c2():
    config = _full_config()
    for name in DEFENSIVE:
        depends = config[name].get("depends_on") or {}
        assert "c2" not in depends, f"{name} must not depend on c2 (absent by default)"
