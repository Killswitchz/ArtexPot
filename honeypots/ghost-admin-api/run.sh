#!/bin/sh
# ghost-admin-api honeypot: fake privileged JSON API with an inert canary bearer.
set -e
PORT=${GHOST_ADMIN_PORT:-18011}
echo "[ghost-admin-api] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/ghost-admin-api.jsonl
