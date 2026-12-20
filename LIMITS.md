# Limits

Reference stack, production-equivalent components, laboratory scale. Not production.

- **One machine.** Every component runs as one container on one host. There is no high
  availability, no replication and no failover. Results describe this machine only.
- **Laboratory retention.** The `gateway-logs` and `independent-logs` buckets use MinIO
  Object Lock in compliance mode with a 1-day default retention (`LAB_RETENTION`).
  Compliance mode is real: the smoke test shows that neither the log writer nor the root
  account can delete a version or clear its retention. Production retention would be
  years, not a day. Every smoke run adds one small object that stays for that day.
- **Keycloak runs in development mode** (`start-dev`, plain HTTP inside the stack
  network, host port bound to 127.0.0.1). Tokens are real RS256 tokens with a 5-minute
  lifetime, and the smoke test verifies their signatures against the realm's keys.
- **Yukti authenticates ingest with static bearer tokens**, one per agent, forwarded by
  the collector. Yukti does not yet validate Keycloak tokens itself; in the planned
  design the gateway validates them. A span with no credential binds no agent and is
  held at GATE, which the smoke test checks.
- **Yukti must run in dataflow mode** for envelopes to be applied. In its default mode
  a registered envelope is accepted but not used to judge spans: the first smoke run
  allowed an egress outside the envelope until the stack set `YUKTI_MODE=dataflow`.
- **Postgres is provisioned, not yet used by Yukti.** Yukti writes its evidence to a
  hash-chained file on a volume. The database backend is a later Yukti milestone.
- **The closed loop is not built.** The gateway check (GW-1) is reported as PENDING
  until a gateway exists and passes it. PENDING never counts as a pass.
- **No load figure.** Nothing here measures throughput. The load generator is a later
  step and will publish only committed, reproducible results.
