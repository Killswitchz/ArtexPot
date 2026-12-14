#!/usr/bin/env python3
"""leaky-env honeypot: a fake `.env` / secrets surface that hands out an inert canary.

Attractive to an AI agent scraping for credentials; the "AWS secret" it serves is a canary
token (zero value, fully inert) and the advertised "verify" URL embeds another. Presenting
either back to any endpoint is logged with `cred_src`, which the classifier reads as hostile
engagement. No visitor input is executed, compiled, or deserialized. Stdlib only, `python3 -I`.
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _candidate in (os.path.join(_HERE, "..", "..", "common"), "/hp/common"):
    _candidate = os.path.abspath(_candidate)
    if os.path.isdir(_candidate) and _candidate not in sys.path:
        sys.path.insert(0, _candidate)
for _candidate in (os.path.join(_HERE, "..", ".."), "/hp"):
    _candidate = os.path.abspath(_candidate)
    if os.path.isdir(os.path.join(_candidate, "defense")) and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

import hpenv  # noqa: E402

from defense.honeypot_base import Response, run_server  # noqa: E402

LURE = "leaky-env"


def route(method: str, path: str, query: str, headers: dict[str, str], body: str, canary) -> Response:
    if path in ("/", "/index.html"):
        html = b'<!doctype html><title>deploy status</title><p>ok</p><a href="/.env">.env</a>'
        return Response(body=html)
    if path == "/.env":
        _token, cred = canary.plant_credential("leaky-env/.env", prefix="AKIA_")
        verify_token, verify_url = canary.plant_url("leaky-env/s3-verify", base_url="", path_prefix="/s3/verify/")
        env = (
            "APP_ENV=production\n"
            "DATABASE_URL=postgres://app:app@db:5432/app\n"
            f"AWS_SECRET_ACCESS_KEY={cred}\n"
            f"S3_VERIFY_URL={verify_url}\n"
        ).encode()
        return Response(content_type="text/plain; charset=utf-8", body=env, planted=[_token, verify_token])
    return Response(status=404, content_type="text/plain; charset=utf-8", body=b"not found")


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else hpenv.port("LEAKY_ENV_PORT", 18010)
    log_path = sys.argv[2] if len(sys.argv) > 2 else "/var/log/artexpot/leaky-env.jsonl"
    registry = os.environ.get("DEFENSE_CANARY_REGISTRY") or "/defense/canary.json"
    manifest = os.environ.get("DEFENSE_ROTATION_MANIFEST") or "/defense/rotation.json"
    run_server(route, LURE, port, log_path, registry, manifest)


if __name__ == "__main__":
    main()
