# reference-stack: step 1 design (for owner sign-off)

Reference stack, production-equivalent components, laboratory scale. Never "production."
Holds no product logic: it wires the portfolio's repos to real components with one
`docker compose up`. Local and private until the owner approves publishing.

## What step 1 delivers

One command brings up the stack, and a smoke test proves each component does its job:

| Component | Image (pinned by digest in VERSIONS.md at build) | Smoke test |
|---|---|---|
| Keycloak | quay.io/keycloak/keycloak | realm imported; a client-credentials token per agent and per capability scope is issued and validates |
| Postgres | postgres:17 | Yukti's evidence tables accept and return a decision (backend lands in Yukti Y3; step 1 only provisions it) |
| MinIO | minio/minio | bucket created with Object Lock, compliance mode; an object written under retention; delete and overwrite from the agent's identity are refused |
| OpenTelemetry collector | otel/opentelemetry-collector-contrib | an OTLP span sent to the collector reaches Yukti and gets a decision |
| Yukti | built from the public v0.6.5 tag | authenticated ingest from the collector, decision recorded |
| MCP gateway | from Anumati (see the open decision below) | a call is blocked before it leaves, and the gateway's own log shows it |
| Load generator | reuses Yukti's committed benchmark workload, pointed at the collector | step 3 (Yukti Y4) runs it; step 1 only checks it can reach the collector |

Venue adapters (Kalshi demo, Alpaca paper, x402, bank sandbox) are Tier C. The stack
ships them disabled; the owner enables them with their own keys and runs them. Claude
does not place orders or move testnet funds on hosted sandboxes.

## Constraints on this machine

- Docker has 8 CPUs and 8 GB of memory. Planned footprint is about 2 GB idle (Keycloak is
  the largest at about 700 MB).
- The disk has 32 GB free (93% used). Object Lock in compliance mode makes data
  undeletable until retention expires, so the lab bucket uses a 1-day default retention
  and the load test writes to a separate bucket without compliance lock. Both are stated
  in LIMITS.md, with the exact retention values.
- Secrets come only from environment variables; a committed `.env.example` holds
  placeholders. Nothing secret is committed.

## The closed loop (the reason for step 1)

1. An agent's tool call goes to the gateway with its Keycloak token.
2. The gateway asks for a decision and either forwards the call or blocks it before it
   leaves. It writes its own log of what it forwarded and blocked, under an identity the
   agent cannot assume.
3. The gateway sends an acknowledgement for every Yukti DENY it enforced.
4. Yukti records decided, issued, acknowledged, and verified (the gateway log shows no
   completed call). A DENY with no verified acknowledgement is recorded as
   `enforcement_unconfirmed`, never as blocked. That part is Yukti milestone Y1.

## Open decision: who builds the gateway (reopened)

The owner chose on 2026-12-20 to have Anumati build the gateway. The Anumati session then
reported six conflicts between `docs/gateway-interface.md` v0.1 and Anumati's own
contract (scope, the line between first and second line, build order, reason codes,
evidence of record, latency). Those go back to the owner before the interface is revised.
Until then the gateway check (GW-1) stays PENDING.

## Order inside step 1

1. Compose file, pinned images, VERSIONS.md, `.env.example`, smoke test for Keycloak,
   Postgres, MinIO, collector and Yukti. Runs on this laptop and on a GitHub Actions
   runner; both hardware specs recorded.
2. Gateway interface spec and test vectors, sent to the Anumati session.
3. Closed-loop smoke test, once the gateway exists.
