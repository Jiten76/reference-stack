# reference-stack: step 1 design (for owner sign-off)

Reference stack, production-equivalent components, laboratory scale. Never "production."
Holds no product logic: it wires the portfolio's repos to real components with one
`docker compose up`.

## What step 1 delivers

One command brings up the stack, and a smoke test proves each component does its job:

| Component | Image (pinned by digest in VERSIONS.md at build) | Smoke test |
|---|---|---|
| Keycloak | quay.io/keycloak/keycloak | realm imported; a client-credentials token per agent and per capability scope is issued and validates |
| Postgres | postgres:17 | Yukti's evidence tables accept and return a decision (backend lands in Yukti Y3; step 1 only provisions it) |
| MinIO | minio/minio | bucket created with Object Lock, compliance mode; an object written under retention; delete and overwrite from the agent's identity are refused |
| OpenTelemetry collector | otel/opentelemetry-collector-contrib | an OTLP span sent to the collector reaches Yukti and gets a decision |
| Yukti | built from the public v0.9.0 tag | authenticated ingest from the collector, decision recorded |
| MCP gateway | built in this repo to docs/gateway-interface.md, as a pool of worker processes | the gateway vectors: each call's outcome, upstream arrivals and the gateway's own locked log line |
| Anumati | built from its public repository at one commit: a decider for the region, a revocation service, grants signed for the run | payments under faults, then an audit of the venue's own orders against proven receipts (PAY-1 to PAY-AUDIT) |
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

## The closed loop (interface v0.2)

1. An agent's tool call goes to the gateway with its Keycloak token.
2. The gateway decides inline, first line only: token, the token's one capability
   against the tool, any standing Yukti instruction, whether the call would carry data out that the agent may
   not send, and Anumati's check for money-moving tools. A blocked call never leaves. It writes its own log under an
   identity the agent cannot assume.
3. The gateway copies every call to Yukti. Yukti decides after the fact. On a DENY it
   issues an instruction that the gateway applies to later calls and acknowledges.
4. Yukti verifies against the gateway log: decided, issued, acknowledged, verified. If
   the triggering call had already completed, that is recorded as
   `completed_before_enforcement`. A missing acknowledgement or log line is recorded as
   `enforcement_unconfirmed`. This is Yukti milestone Y1 (ADR-0002), released in Yukti
   0.7.0; the stack pins 0.9.0.

## Gateway ownership (settled with the Anumati session, owner approval pending)

- The gateway is wiring code in this repo. Anumati owns `check()`, its reason codes and
  its receipt schema. Yukti stays second line and is never on the inline path.
- The Anumati session checked this split against its contract and found no conflict.
  Its four notes are in `docs/gateway-interface.md` v0.2.
- With no decider, or no usable answer from it, every money-moving call is blocked with
  `check_unavailable`.

## Networks and credentials

- Two networks. `control` holds the identity provider, database, log bucket, Yukti and
  collector. `edge` holds the upstream services. The gateway sits on both and denies
  egress into `control`; the stand-in upstream sits on `edge` only and cannot resolve
  the control plane (NET-1).
- Each container gets only the credentials it reads. The test runners no longer get the
  whole `.env`: the vector runner holds the agents' client secrets, the instruction
  credential and the read-only log reader; the benchmark one client secret and the log
  reader; the smoke runner the identities its checks exercise.

## Gateway under load (what was fixed, and how each fix is tested)

An audit after the first full vector run found the gateway correct per call but not
built to stay correct under load or abuse. Each fix has a test:

| Found | Fixed | Test |
|---|---|---|
| No limit on threads: every connection got one, forever if it sent nothing | connections capped (256), idle ones closed after 15 s, calls in flight capped (64, then 503) | GW-X14, GW-X15, GW-X16 |
| A negative Content-Length made the gateway read until the client hung up | refused with 400, connection closed | GW-X13 |
| A new TCP connection for every call | HTTP/1.1 keep-alive | GW-X12 |
| A down Yukti added its 1 s timeout to every call | v0.4: copies wait on disk and are sent in the background (until then, Yukti was skipped for 5 s after a failure, and those copies were lost) | GW-X17, GW-X25 |
| Any https host was fetched, including the log bucket, identity provider, loopback and cloud metadata | egress step: resolve once, deny by address, connect to the checked address | GW-X6 to GW-X11 |
| A URL could name any port | port 443 only | GW-X10 |
| The span-to-log index grew by one entry per call, in memory and on disk, forever | bounded to 24 hours, hourly files removed when expired | UNIT-1 (`gateway/test_units.py`) |
| Instruction matching scanned every instruction on every call | one lookup by principal and target | UNIT-1 |
| The TLS context was rebuilt on every call | built once | UNIT-1 |
| The stand-in upstream's listen queue stayed at 5 (set after listening started), so 64 calls at once lost 6 to connection resets | set before listening | GW-X15 (the kernel counted 40 listen overflows in the failing run) |
| The read-only log reader could not confirm the bucket's lock | may read the bucket's lock setting, still cannot write or delete | S3-5 |
| With the connection cap full, the gateway refused its own health check and looked dead while working | loopback (the in-container health check) has its own small pool | GW-X16 counts exactly the test's refusals; UNIT-1 |
| One `compose up` recreating the gateway together with the one-shot MinIO setup left the gateway Created, never started (Compose 5.8.1) | smoke.sh starts dependencies and the setup first, then the gateway | the smoke run itself |
| v0.2.2: on a kept-alive connection every answer after the first waited about 40 ms (Nagle's algorithm holding the body until the client's delayed acknowledgement of the headers), in the gateway and the stand-in upstream; found because forward took 44 ms of wall time for 0.9 ms of CPU | TCP_NODELAY on accepted connections in both | GW-X20 failed at a 47 ms median before the fix and passes at 11.7 ms after |
| v0.3.0: a block compared the host as the agent wrote it, so another spelling of the same host got through; malformed hosts dropped the connection unlogged | one form for every host before any check; malformed ones refused and logged | GW-X23, GW-X24, UNIT-1 |
| v0.2.2: one process could not use more than one CPU | a supervisor and worker processes on one port, sharing the instruction file and a counter file | GW-X18 (an instruction reaches every worker), POOL-1 (restart), UNIT-1 (incl. a real second process) |

## Measured throughput and what limits it

See LIMITS.md, `results/2026-12-21-apple-m2-gateway-pool/README.md` and
`results/2026-12-21-apple-m2-yukti-ledger-size/README.md`. With a fresh Yukti ledger a
pool of 2 forwarded 687 to 781 calls per second on this laptop (single runs, wide
spread). The earlier 295 to 404 was Yukti 0.6.5 slowed by a 455 MB ledger, fixed in Yukti
0.6.6, which the stack now runs. The owner chose more Yukti
capacity over sending the copy off the call's path, so every call still waits for its
copy. The single MinIO is the next shared limit.

## Order inside step 1

1. Compose file, pinned images, VERSIONS.md, `.env.example`, smoke test for Keycloak,
   Postgres, MinIO, collector and Yukti. Runs on this laptop and on a GitHub Actions
   runner; both hardware specs recorded.
2. Gateway interface spec and test vectors, sent to the Anumati session.
3. Closed-loop smoke test, once the gateway exists.
