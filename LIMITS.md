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
- **The gateway is built; the closed loop is not.** Six vectors stay PENDING, and
  PENDING never counts as a pass:
  - GW-02 and GW-04 need Yukti to judge the gateway's copy as the agent. Yukti 0.6.5
    binds a span to the credential that sent it, so the copy is judged as
    `reference-gateway`. Yukti also issues no instructions yet (milestone Y1). The test
    runner stands in for Yukti to exercise the gateway's side of the instruction path.
  - GW-11 to GW-14 need Anumati's `check()` wired. Until then every money-moving call
    is blocked with `check_unavailable` and never leaves; the vectors check that.
- **One call can be forwarded and not logged.** The gateway refuses calls once a log
  write fails, but the call whose write failed may already have reached the upstream.
  Closing that window needs a write before forwarding (two writes per call), not done.
- **Yukti is on the response path.** The span copy is sent before the agent gets its
  answer, so the log line can say truthfully whether Yukti received it. A healthy Yukti
  adds its response time to every call. A failed copy makes the gateway skip Yukti for
  5 s, so one call per 5 s waits the 1 s copy timeout while Yukti is down.
- **Refusals before any check are not logged.** A call refused because the log is
  unwritable, or because 64 calls are already in flight, gets HTTP 503 and leaves no log
  line; the gateway counts them in `/healthz`. Nothing was forwarded for them.
- **Instructions have no lift and live per state directory.** An applied instruction
  blocks that principal and target until the gateway's state directory is replaced.
  Each test run uses a fresh one (`GATEWAY_RUN`); earlier ones stay in the volume.
- **Egress denial is by address, configured per deployment.** Loopback, link-local
  (cloud metadata), unspecified and multicast are always denied, plus the control-plane
  subnet named in compose. Private address ranges in general are not denied, because
  the lab's upstream lives in one; a real deployment would deny them too.
- **Load figure: one gateway process, about 170 to 190 calls per second, on this
  laptop.** Two committed runs of `gateway/bench.py` (2,000 calls per workload, 16 at
  once, every component on one Apple M2 under Docker Desktop with 8 CPUs and 8 GB):
  forwarded calls 169 and 188 per second, median latency 90 and 77 ms; calls blocked
  at the capability step 216 and 244 per second. Every call was answered, forwarded
  calls equal upstream arrivals, and each call left exactly one locked log object.
  Results: `results/2026-12-21-apple-m2-gateway-bench-run1.json` and `-run2.json`.
  A lab figure for this machine only, not a capacity claim. The changelog's earlier
  7,500 events/s did not reproduce and is not claimed.
- **The limit is the gateway process itself.** It ran at one full CPU while every other
  component had room (`results/2026-12-21-apple-m2-gateway-steps.txt`): about 5 ms of
  CPU per call in one Python process, which runs one thread at a time. More cores need
  more gateway processes, and then every process must see every Yukti instruction; the
  interface does not yet say how instructions reach more than one gateway instance.
  Reusing connections to MinIO, Yukti and upstreams would cut per-call cost but would
  not remove the one-process limit.
