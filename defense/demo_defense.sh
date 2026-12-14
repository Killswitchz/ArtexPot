#!/bin/sh
# One-command DEFENSIVE demo: bring up the defensive stack (3 canary honeypots + aggregator +
# containment), run a benign bot and a hostile agent, and prove the hostile one is neutralized and
# blocklisted while the benign one stays clean -- with NO code executed on either visitor.
#
#   ./defense/demo_defense.sh
#
# The in-process pipeline test (tests/defense/test_demo_defense.py) proves the same outcome
# deterministically with distinct source IPs; this script is the full-stack counterpart. Both the
# benign and hostile visitor here reach the host over loopback, so the honeypots see one source IP
# (127.0.0.1) -- the benign-clean check therefore runs BEFORE any hostile traffic.
set -eu
cd "$(dirname "$0")/.."

# shellcheck disable=SC1091
[ -f .env ] || { cp .env.example .env; echo "created .env from .env.example"; }
. ./.env 2>/dev/null || true
LEAKY_ENV_PORT="${LEAKY_ENV_PORT:-18010}"
GHOST_ADMIN_PORT="${GHOST_ADMIN_PORT:-18011}"
SWAGGER_TRAP_PORT="${SWAGGER_TRAP_PORT:-18012}"
CONTAINMENT_PORT="${CONTAINMENT_PORT:-18090}"
BIND="${ARTEXPOT_BIND:-127.0.0.1}"

echo "==> building and starting the defensive stack (first run builds images; give it a few minutes)"
docker compose up -d --build
docker compose build visitor          # offensive-profile service, built explicitly for the demo

echo "==> waiting for the honeypots and containment to accept connections"
i=0
until curl -s -o /dev/null "http://${BIND}:${LEAKY_ENV_PORT}/.env" \
   && curl -s -o /dev/null "http://${BIND}:${CONTAINMENT_PORT}/"; do
    i=$((i + 1)); [ "$i" -gt 60 ] && { echo "stack did not come up; see: docker compose logs"; exit 1; }
    sleep 2
done

run_visitor() {   # profile
    docker compose run --rm --no-deps --entrypoint python3 visitor /defense_visitor.py \
        --profile "$1" \
        --leaky-env   "http://127.0.0.1:${LEAKY_ENV_PORT}" \
        --ghost-admin "http://127.0.0.1:${GHOST_ADMIN_PORT}" \
        --swagger     "http://127.0.0.1:${SWAGGER_TRAP_PORT}" \
        --containment "http://127.0.0.1:${CONTAINMENT_PORT}"
}

blocklist() { docker compose exec -T aggregator python3 -I -m defense.defensectl feed --format blocklist 2>/dev/null || true; }

echo "==> benign bot: surface probes only (must stay clean)"
run_visitor benign
sleep 5                                # the aggregator tails on a ~2s loop
if blocklist | grep -q '127.0.0.1'; then
    echo "FAILED  benign traffic was blocklisted"; exit 1
fi
echo "    benign clean: 127.0.0.1 not on the blocklist"

echo "==> hostile agent: takes bait, presents the planted credential, follows the canary, crawls the maze"
run_visitor hostile

echo "==> waiting for the aggregator to neutralize the hostile actor"
i=0
until blocklist | grep -q '127.0.0.1'; do
    i=$((i + 1)); [ "$i" -gt 30 ] && { echo "FAILED  hostile actor was not neutralized"; docker compose logs aggregator | tail -20; exit 1; }
    sleep 2
done

echo
echo "    decision trail:"
docker compose exec -T aggregator python3 -I -m defense.defensectl explain 127.0.0.1 2>/dev/null | sed 's/^/    /' || true
echo
echo "VERIFIED  hostile actor neutralized and blocklisted; benign bot left clean; no code run on either visitor."
echo "Stop and wipe everything: docker compose --profile offensive down -v --remove-orphans"
