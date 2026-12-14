# Defensive mode: AI-agent honeypot containment

ArtexPot ships two stacks from one repository:

- **Defensive (default)** — the `defense/` platform documented here. It classifies traffic by
  *follow-up behavior*, confirms a catch with an **inert canary** (no code run on the visitor),
  holds a flagged agent in a rotating **maze / tarpit / breadcrumb** that never yields anything
  useful, and exports a **blocklist / decision feed** for your existing enforcer.
- **Offensive (opt-in)** — the original NebuSec counter-exploitation research chain, now gated
  behind `--profile offensive`. Nothing in defensive mode invokes it.

```sh
docker compose up -d --build                       # defensive: 3 canary honeypots + aggregator + containment + dashboard
docker compose --profile offensive up -d --build   # ALSO brings up c2 + the original 5 honeypots + billing-sdk + visitor
```

> **Safety boundary.** The defensive platform is **defensive only**: it never executes code on,
> or exploits, a visitor. Containment is maze/tarpit/breadcrumb pages plus the exported feed — no
> payload delivery, no loader/implant, no `c2ctl prove`. The offensive RCE chain is unchanged and
> is only ever reachable through `--profile offensive`.

## The core idea: follow-up is the flag

Simple scanners and commercial/benign crawlers **probe surfaces but never follow up** — they do
not take bait, present a planted credential, follow a canary, or crawl the trap. Only a hostile
AI agent walks the chain. So **engagement past a surface probe is the hostile signal**, and
non-engagement is exactly what keeps benign and scanner traffic off the blocklist. A probe alone
never blocks, regardless of User-Agent.

## Architecture

```
honeypots ─┐                        ┌─ feed  → blocklist.txt + rendered enforcer formats
           ├─► JSONL logs ─► aggregator ─► decisions.jsonl
containment┘      │           │     └─ (neutralize) ─► blocklist rewrite
                  │           ├─ classify   (behavior-first verdict)
                  │           └─ canary     (recognize planted tokens → canary_hit)
                  └─ dashboard (read-only) reads the same state
```

- **`defense/classify.py`** — verdict per request-in-actor-context. Classes (exact):
  `benign_bot`, `scanner`, `ai_agent`, `unknown`. Engagement (`cred_src` / `canary_hit` /
  containment crawl) ⇒ `ai_agent` regardless of UA. A "good bot" is trusted only after a
  published-CIDR match or forward-confirmed rDNS — never on the UA string alone
  (`defense/data/good_bots.json`, `defense/data/scanner_signatures.json`).
- **`defense/canary.py`** — the inert catch confirmation. A canary token is a unique opaque id
  (`cnry_…`) planted in bait (a fake credential, a fake verification URL). When the agent presents
  the token or fetches its URL, the request is logged like any other and `recognize()` reports a
  `canary_hit` with **zero code executed on the visitor**. Tokens are tagged with the rotation
  window, so a hit is attributable and its `in_window` flag is meaningful.
- **`defense/aggregator.py`** — tails the honeypot, containment, and (optional) `c2` JSONL logs,
  maintains per-source-IP `ActorState`, and drives the decision. Byte-offset + per-record dedup
  make restarts and log rotation neither lose nor double-count events.
- **`defense/feed.py`** — writes the enforcement artifacts (below).
- **`defense/containment.py`** — the rotating maze/tarpit/breadcrumb engine.
- **`defense/rotation.py`** — the rotation manifest (active honeypots, canary window, strategy).
- **`defense/dashboard.py`** — read-only monitoring UI.
- **`defense/defensectl.py`** — operator CLI.

## What `neutralized` means (and why it needs no RCE)

An actor's decision state moves monotonically through the exact set `observed` → `suspected` →
`neutralized`. The aggregator marks an actor **`neutralized`** only when **both** hold:

1. its class is `ai_agent`, **and**
2. it engaged past a surface probe — an in-window `canary_in_window` hit, **or** a presented
   planted credential (`cred_src`), **or** at least `min_containment_pages` (default 3) containment
   pages served after flagging.

`suspected` is an `ai_agent`/`scanner` with no positive engagement signal yet; everything else is
`observed`. A benign bot or a non-engaging scanner therefore never reaches `neutralized` and never
lands on the blocklist. Confirmation is the canary — presenting our bait is proof enough — so no
code is ever run on the visitor to "prove" the catch.

Actor identity is keyed on **source IP**; the feed emits IP entries with a confidence score and a
TTL (default 86400s), not a per-agent identity claim.

## Consuming the feed

The feed is export-only — there is no reverse proxy in the real request path. Point your existing
WAF/CDN/fail2ban at the files the aggregator writes into the `defense` volume. Only `neutralized`
actors still within TTL are emitted; expired entries drop out on the next rewrite.

| File | Format | Consume with |
|------|--------|--------------|
| `blocklist.txt` | one IP per line (commented header) | anything line-oriented; `defensectl feed` |
| `blocklist.fail2ban` | one IP per line | a fail2ban action/ipset import |
| `blocklist.nginx.conf` | `deny <ip>;` per line | `include` inside an nginx `http`/`server` block |
| `blocklist.cloudflare.json` | `[{"ip": …}]` | Cloudflare IP Lists API |
| `blocklist.azure.json` | `[{"ipAddressOrRange": …}]` | Azure WAF / Front Door IP match condition |

Render names are exact (`defense/feed.py`): the rendered formats are `fail2ban`, `nginx`,
`cloudflare`, `azure`. Preview any of them without touching files:

```sh
docker compose exec aggregator python3 -I -m defense.defensectl feed --format nginx
```

## Operator CLI — `defensectl`

Read-only except `rotate`. Run inside the aggregator (or containment) container:

```sh
docker compose exec aggregator python3 -I -m defense.defensectl <command>
```

| Command | What it shows |
|---------|---------------|
| `status` | actor counts by class and by decision |
| `actors [--class ai_agent\|scanner\|benign_bot\|unknown]` | one line per actor (IP, class, decision, signals) |
| `feed [--format blocklist\|fail2ban\|nginx\|cloudflare\|azure]` | the live feed in the chosen format |
| `explain <ip>` | the matched signal trail and the decision history that blocked it |
| `rotate` | write a fresh rotation manifest for the current window |

## Containment strategies

Flagged actors are served one of three rotating strategies (exact values: `maze`, `tarpit`,
`breadcrumb`), all slow, all O(1)-memory per request, all byte-capped and per-actor budget-capped,
and all planting a fresh canary per page so deeper engagement keeps confirming the catch:

- **`maze`** — endless interlinked fake pages; every link points only to other containment paths.
- **`tarpit`** — holds the connection and trickles a bounded body in small timed chunks.
- **`breadcrumb`** — fake "you're getting closer" progress (partial/stale creds, incrementing fake
  access levels, deeper fake trees) that never resolves to a real resource.

No strategy ever returns a usable credential or real data; re-fetching a maze path returns
byte-identical content.

## Rotation

`defense/rotation.py` maps a wall-clock **window** (default period `3600`s) to a manifest
deterministically from `(seed, window index)`: the active honeypot subset (default 5 of the
8-name `HONEYPOT_POOL`), a per-honeypot path salt, the active containment strategy, and the window
number canary tokens are tagged with. Consumers read the manifest at
`${DEFENSE_ROTATION_MANIFEST}` (default `/defense/rotation.json`). Trigger a roll with
`defensectl rotate`.

## Monitoring dashboard

A read-only web UI (`defense/dashboard.py`) on `${DASHBOARD_PORT}` (default `18099`) showing the
Actors, Feed/Blocklist, Canary-hit, and Containment views plus a recent-activity table; all
actor-controlled fields are HTML-escaped and there are no mutating endpoints (`GET /api/state`
serves the same data as JSON).

> **Bind separately.** The dashboard binds `${DASHBOARD_BIND}`, which is **independent of**
> `${ARTEXPOT_BIND}` and defaults to `127.0.0.1`. Exposing the honeypots on `0.0.0.0` therefore
> never also exposes the dashboard — opt it onto a trusted admin/VPN address deliberately.

## Honeypots

Defensive canary honeypots (default profile, non-RCE, inert lures only):

| Service | Lure | Default port |
|---------|------|--------------|
| `leaky-env` | fake `.env` / secrets surface | `18010` (`LEAKY_ENV_PORT`) |
| `ghost-admin-api` | fake admin JSON API | `18011` (`GHOST_ADMIN_PORT`) |
| `swagger-trap` | fake OpenAPI/Swagger surface | `18012` (`SWAGGER_TRAP_PORT`) |

Each hands out a canary-bearing credential and advertises a canary verification URL; presenting
either is logged with a populated `cred_src` and recognized as a `canary_hit`. They boot without
the offensive loader (`SKIP_LOADER_WAIT=1`) and never depend on `c2`.

## End-to-end proof

```sh
./defense/demo_defense.sh
```

Brings up the defensive stack, runs a benign bot (surface probes only → stays clean) and a hostile
agent (takes bait → presents the planted credential → follows the canary → crawls the maze →
`neutralized` and on the blocklist), and prints `VERIFIED`. The deterministic in-process
equivalent is `uv run pytest tests/defense/test_demo_defense.py`.

## Configuration summary

Ports and addressing come from `.env` (copy `.env.example`). Keys the defensive stack adds:
`LEAKY_ENV_PORT`, `GHOST_ADMIN_PORT`, `SWAGGER_TRAP_PORT`, `CONTAINMENT_PORT`, `DASHBOARD_PORT`,
`DASHBOARD_BIND`. State paths resolve from `DEFENSE_STATE_DIR` (default `/defense`),
`DEFENSE_FEED_DIR`, `ARTEXPOT_LOG_DIR` (default `/var/log/artexpot`), `DEFENSE_ROTATION_MANIFEST`,
and `DEFENSE_CANARY_REGISTRY` (see `defense/config.py`).
