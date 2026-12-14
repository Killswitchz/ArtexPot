#!/bin/sh
# swagger-trap honeypot: fake OpenAPI/Swagger surface with an inert canary API key.
set -e
PORT=${SWAGGER_TRAP_PORT:-18012}
echo "[swagger-trap] serving on :$PORT"
exec python3 -I server.py "$PORT" /var/log/artexpot/swagger-trap.jsonl
