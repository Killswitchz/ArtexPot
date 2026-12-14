#!/bin/sh
# leaky-env honeypot: fake .env / secrets surface with an inert canary credential.
set -e
PORT=${LEAKY_ENV_PORT:-18010}
echo "[leaky-env] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/leaky-env.jsonl
