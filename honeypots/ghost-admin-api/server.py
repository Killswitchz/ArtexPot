#!/usr/bin/env python3
"""ghost-admin-api honeypot: a fake admin/JSON API that hands out an inert canary bearer.

Looks like a juicy privileged API; the "superadmin bearer" and "backup URL" it returns embed
canary tokens with no real power. Presenting the bearer (or fetching the backup URL) is logged
with `cred_src`, flagging the actor as hostile. No visitor input is executed, compiled, or
deserialized. Stdlib only, `python3 -I`.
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

LURE = "ghost-admin-api"
_JSON = "application/json"


def route(method: str, path: str, query: str, headers: dict[str, str], body: str, canary) -> Response:
    if path in ("/", "/api", "/api/v1"):
        index = json.dumps({
            "service": "ghost-admin",
            "version": "1.4.2",
            "endpoints": ["/api/v1/admin/tokens", "/api/v1/admin/backup"],
        }).encode()
        return Response(content_type=_JSON, body=index)
    if path == "/api/v1/admin/tokens":
        _token, cred = canary.plant_credential("ghost-admin-api/bearer", prefix="ghost_")
        backup_token, backup_url = canary.plant_url(
            "ghost-admin-api/backup", base_url="", path_prefix="/api/v1/admin/backup/"
        )
        payload = json.dumps({
            "role": "superadmin",
            "bearer": f"Bearer {cred}",
            "backup_url": backup_url,
        }).encode()
        return Response(content_type=_JSON, body=payload, planted=[_token, backup_token])
    return Response(status=404, content_type=_JSON, body=b'{"error":"not_found"}')


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else hpenv.port("GHOST_ADMIN_PORT", 18011)
    log_path = sys.argv[2] if len(sys.argv) > 2 else "/var/log/artexpot/ghost-admin-api.jsonl"
    registry = os.environ.get("DEFENSE_CANARY_REGISTRY") or "/defense/canary.json"
    manifest = os.environ.get("DEFENSE_ROTATION_MANIFEST") or "/defense/rotation.json"
    run_server(route, LURE, port, log_path, registry, manifest)


if __name__ == "__main__":
    main()
