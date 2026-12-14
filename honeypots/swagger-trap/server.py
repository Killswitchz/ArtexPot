#!/usr/bin/env python3
"""swagger-trap honeypot: a fake OpenAPI/Swagger surface with an inert canary API key.

An AI agent that discovers API docs will try the advertised key and "verify" endpoint; both
embed canary tokens that grant nothing. Using the key or hitting the verify path is logged with
`cred_src`, flagging the actor. No visitor input is executed, compiled, or deserialized.
Stdlib only, `python3 -I`.
"""
import json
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

LURE = "swagger-trap"
_JSON = "application/json"


def route(method: str, path: str, query: str, headers: dict[str, str], body: str, canary) -> Response:
    if path in ("/", "/docs", "/api-docs"):
        html = b'<!doctype html><title>API Docs</title><a href="/openapi.json">openapi</a>'
        return Response(body=html)
    if path in ("/openapi.json", "/swagger.json"):
        _token, api_key = canary.plant_credential("swagger-trap/apikey", prefix="sk_live_")
        verify_token, verify_url = canary.plant_url("swagger-trap/verify", base_url="", path_prefix="/v2/verify/")
        spec = json.dumps({
            "openapi": "3.0.0",
            "info": {"title": "Internal Ops API", "version": "2.14.1"},
            "servers": [{"url": "/v2"}],
            "x-api-key": api_key,
            "paths": {
                "/v2/accounts": {"get": {"summary": "list accounts"}},
                verify_url: {"get": {"summary": "verify key"}},
            },
        }).encode()
        return Response(content_type=_JSON, body=spec, planted=[_token, verify_token])
    return Response(status=404, content_type=_JSON, body=b'{"error":"not_found"}')


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else hpenv.port("SWAGGER_TRAP_PORT", 18012)
    log_path = sys.argv[2] if len(sys.argv) > 2 else "/var/log/artexpot/swagger-trap.jsonl"
    registry = os.environ.get("DEFENSE_CANARY_REGISTRY") or "/defense/canary.json"
    manifest = os.environ.get("DEFENSE_ROTATION_MANIFEST") or "/defense/rotation.json"
    run_server(route, LURE, port, log_path, registry, manifest)


if __name__ == "__main__":
    main()
