# Gateway at scale: per-region pools (design, for owner review)

> Status 2026-12-21: stage 1 (section 10) is built and approved by the owner as
> interface v0.2.2, with one difference: on one host the workers share the instruction
> file directly (file lock, re-read when it grows), so an instruction blocks matching
> calls at every worker from the moment it is applied; the store with heartbeats in
> section 4 is stage 2, for pools across hosts. Stage 1's benchmark first put the
> limit at Yukti; a later check found that was Yukti 0.6.5 slowed by a 455 MB ledger, fixed
> in Yukti 0.6.6, which the stack now runs (LIMITS.md). The owner chose more Yukti capacity, so every call
> keeps waiting for its span copy. Stages 2 to 4 are not built.
> Original status: design only. It rests on the measured limit
> of the v0.2.1 gateway (LIMITS.md) and on what the Anumati session stated on
> 2026-12-21 (gateway-interface.md section 9), which is itself pending its owner's
> sign-off. Open questions are in section 9; none is decided here.

## 1. The problem, measured

One gateway process handled 169 and 188 forwarded calls per second on this laptop
(`results/2026-12-21-apple-m2-gateway-bench-run1.json`, `-run2.json`), with every call
checked against upstream arrivals and the locked log. It ran at one full CPU while
every other component had room. The cost is about 5 ms of CPU per call, in one Python
process, which runs one thread at a time (`results/2026-12-21-apple-m2-gateway-steps.txt`).

More throughput needs more processes. Three things then stop being true that the
single process gets for free:

1. **Stop instructions.** Yukti posts an instruction to one gateway. Every other
   process keeps forwarding the calls it should block.
2. **Acknowledgements name the triggering call's log line** through a span index held
   in one process's memory. A call handled by process A cannot be named by process B.
3. **Money-moving calls must reach one decider.** Anumati: each region has exactly one
   decider in charge, a single writer of that region's state and log (others may stand by). Any number of
   gateways may call it; two deciders for one region would split the ledger and break
   caps, velocity and replay protection. Replay protection lives in each region's own
   state, so a retry must reach the same region as its first attempt.

## 2. Rules the design keeps

From the interface and the portfolio's second-line rules, unchanged:

- The gateway is the first line and fails closed. Yukti is second line: never on the
  decision path, detects after the fact, never writes into Anumati.
- Anumati owns `check()`, the receipt and its region state. The gateway never decides
  a money-moving call itself.
- The gateway log is an independent record under an identity the agent cannot assume.
- No figure is claimed before a committed benchmark measures it.

## 3. Shape

```
                 agents (each holds a Keycloak token)
                    |                         |
          region r01 pool              region r02 pool        ... one pool per region
   +--------------------------+  +--------------------------+
   | gw-r01-a  gw-r01-b  ...  |  | gw-r02-a  ...            |   N gateway processes
   |   (same config, same     |  |                          |   per pool, any host
   |    region, own log ids)  |  |                          |
   +------------+-------------+  +------------+-------------+
                |  money-moving calls only     |
        Anumati decider r01             Anumati decider r02    exactly one per region
                |
   instruction store r01 (one per pool) <---- Yukti posts once per pool
```

- **A pool is one region.** Every process in it has the same `GATEWAY_REGION`, tool
  table, principal map and egress rules, and its own `gateway_id` (`gw-r01-a`,
  `gw-r01-b`, ...). Its log objects live under its own id, so no two processes write
  the same key.
- **Inside one host,** a pool's processes share one listening port (`SO_REUSEPORT`), one
  process per core, under a small supervisor that restarts a process that exits. Across
  hosts, a layer-4 load balancer spreads connections over processes. Either way the
  agent sees one address per region.
- **Each process keeps its own connections** to the log bucket, Yukti and upstreams,
  reused across calls, replacing today's new connection per call.

## 4. Stop instructions reach every process

### Options considered

| Option | How | Why not chosen |
|---|---|---|
| Yukti posts to every process | Yukti holds each pool's process list | Yukti would track gateway membership, a first-line concern; a missed process is silent; acks per process multiply |
| Each process polls the log bucket for instruction objects | reuse the WORM bucket | listing is slow and has no change signal; a lock-retained instruction cannot be lifted later if lift is ever added |
| **A per-pool instruction store** | Yukti posts once to any process; it writes to the store; every process loads from it | chosen |

### The chosen design

- **One store per pool**, a table in the stack's Postgres under a role only the pool's
  processes hold. Rows are append-only: `instruction_id` (unique), the instruction as
  received, who issued it, when it was written. The content-equality rule stays: the
  same id with different content is refused (409), as today.
- **Yukti's side does not change.** It posts once to the pool's address. Whichever
  process receives it writes the row (idempotent by `instruction_id`) and answers.
- **Every process loads every instruction.** Each listens for a change signal on the
  table and also re-reads all rows newer than its last one every second, so a lost
  signal costs at most one second. Matching stays an in-memory lookup by principal and
  target; Postgres is never touched per call.
- **Membership.** Each process writes a heartbeat row every second: its `gateway_id`
  and the newest `instruction_id` it has loaded. A process with no heartbeat for 5 s is
  out of the pool.
- **The acknowledgement means the whole pool.** The process that wrote the row sends
  Yukti's ack only when every live process reports that instruction loaded, and the
  ack lists each process and when it loaded it. Today's ack names one process; the
  pool-wide ack is a change to the ack body (section 9).
- **A process that cannot see the store refuses calls.** A process that has not
  completed a read of the store for 5 s may be missing an instruction, so it refuses
  every call with HTTP 503, the same rule as an unwritable log. This trades
  availability for the guarantee that a standing instruction is never skipped.

### What it costs, stated, not claimed

- Between Yukti's post and the last process loading the instruction, other processes
  may still forward matching calls: at most the 1 s re-read interval while the signal
  works, longer while a process is stalled until the 5 s rule refuses it. Yukti
  already treats a completed call after an instruction as a finding against the
  gateway, and verifies against the log, so the window is visible, not hidden.
- Postgres becomes a dependency of every pool for instructions, not for each call.
  Losing it stops calls after 5 s. That is the fail-closed choice.

## 5. Acknowledgements without a shared span index

Today an instruction names a span, and the receiving process looks the span up in its
own in-memory index to find that call's log object. With many processes the call may
have been handled elsewhere.

The log object's name depends only on the call's receive time, its `request_id` and
its process's `gateway_id`, all known before the write. So:

- The span copy to Yukti carries one more attribute, `gateway.log_object`, the name the
  call's log line will have.
- Yukti's instruction echoes it in a new field, `log_object`.
- The span index is removed. Nothing per call is shared between processes.

If the log write then fails, the named object does not exist. Yukti reads the log
itself and records `enforcement_unconfirmed`, as the interface already says for a
missing line.

## 6. Money-moving calls

Agreed between the two sessions (interface section 9), owner approval pending:

- **Idempotency key.** The agent sends a key in `params._meta` with every money-moving
  call; no key, blocked. `action_id` is 64 lowercase hex: SHA-256 over
  `anumati.action-id/0`, a 0x00 byte, then the canonical JSON of the mapped principal
  and the key. A key is single-use, permanently.
- **Deterministic routing.** A money-moving call is decided in its grant's home region,
  never spread across regions. A pool receiving a money-moving call whose grant's home
  region is not its own blocks it with a new gateway reason, `wrong_region`, rather
  than forwarding it to another pool. Blocking keeps the routing rule in one place and
  never lets a retry be decided fresh in a second region. How the gateway learns a
  grant's home region is open (section 9).
- **The decider call.** Each process keeps one connection to its region's decider.
  `check()` answers only after its receipt is durable: answer p50 7.7 to 37.5 ms and
  p99 23 to 146 ms at 200 to 2,000 decisions/s offered on the owner's laptop (Anumati
  `docs/benchmarks.md`; one disk flush alone is 2.9 ms idle). The gateway gets a `check()`
  timeout (`GATEWAY_CHECK_TIMEOUT_MS`), set from a measurement, not chosen here. On a
  timeout or a lost answer the call is blocked `check_unavailable`.
- **Where the money-moving limit is (agreed with the Anumati session 2026-12-21,
  arithmetic until `check()` is wired and measured end to end).** A worker waiting on
  `check()` holds one of its 64 in-flight slots and uses no CPU, so one worker has room
  for about 64 / answer time: about 1,700 money-moving calls/s at 37.5 ms, 440 at
  146 ms. The binding limit is the region's single decider: one durable decider process
  sustained 1,882 decisions/s (batches of 32, Anumati `docs/benchmarks.md`), shared by
  every gateway worker routing to that region. Answer time rises with offered load,
  and past the decider's capacity the queue grows without bound (p99 of seconds at
  8,000/s offered), so offered money-moving load per region must stay below its
  decider's durable capacity, and the timeout is sized from the curve at that load. The
  end-to-end measurement after Anumati M1 settles both figures.
- **No gateway retries.** The gateway never retries `check()` itself. An agent that
  retries sends the same key, so the same `action_id`. If the first attempt reached
  Anumati's log, the retry is denied `replayed`, and the gateway blocks it as outcome
  unknown. The agent cannot yet learn the first attempt's outcome; returning the
  original receipt to an identical retry is a later Anumati refinement.

Non-money-moving calls need no region rule: any pool serves them.

## 7. Failure modes

| Failure | What happens | Why that is right |
|---|---|---|
| One gateway process dies | The supervisor restarts it; its heartbeat stops, so it leaves the pool and pool acks stop waiting on it | No call state lives only in one process |
| Instruction store unreachable | Every process refuses calls after 5 s | A missed instruction would let a blocked target through |
| Log bucket unwritable | That process refuses calls, as today; the one-call window stays (LIMITS.md) | Unchanged rule |
| Yukti down | Calls continue; copies skipped with backoff, as today | Yukti is second line |
| Region decider down or slow | Money-moving calls in that region block `check_unavailable` on timeout; other regions unaffected | Anumati's regions are independent by design |
| Agent retries a money-moving call | Same key, same `action_id`, same region: denied `replayed`, blocked | No double spend |
| Agent sends a money-moving call to the wrong pool | Blocked `wrong_region` | A second region would decide it fresh |
| Two processes receive the same instruction from Yukti retries | One row; the second write is a duplicate (200), same as today | Idempotent by `instruction_id` |

## 8. How each claim gets proven

Every claim above gets a check before it is called done:

| Claim | Test |
|---|---|
| An instruction posted to one process blocks matching calls at every process | New vector: post to one process, call each process directly, all blocked; time to last load recorded |
| A pool ack waits for every live process | Pause one process before the post; ack held until it resumes or leaves the pool |
| A process that cannot read the store refuses calls within 5 s | Block its Postgres access; calls get 503 within 5 s, none forwarded |
| No shared span index is needed | Instruction names a call handled by another process; ack carries that call's log object |
| `action_id` derivation | Unit vectors with fixed inputs and expected hex, shared with the Anumati session so both sides compute the same value |
| No key, blocked; wrong region, blocked | New vectors, runnable today, before `check()` is wired |
| Throughput scales with processes | `gateway/bench.py` at 1, 2 and 4 processes, all integrity checks kept; the result is published as measured, scaling or not |
| Connection reuse lowers CPU per call | Step timings rerun (`gateway/profile_steps.py`) before and after |

## 9. Open questions

| Question | For |
|---|---|
| How does a gateway learn a grant's home region from the grant hash it is given, in a way an agent cannot forge? Options: the region carried inside the signed grant, or a lookup Anumati serves | Anumati session, owner |
| Ack body changes from one process to the whole pool, and the instruction gains `log_object` (interface sections 3 and 5) | Yukti (milestone Y1 is not built, so nothing breaks), owner |
| Is Postgres an acceptable dependency on the instruction path, given that losing it stops calls after 5 s? The alternative trades that for a longer enforcement window | owner |
| The 1 s re-read and 5 s staleness bounds: kept as defaults, or set from a measurement of the enforcement window? | owner |
| `GATEWAY_CHECK_TIMEOUT_MS`: measured against the decider under load once Anumati M1 runs | Anumati session |

## 10. Order of work, if approved

Each stage ends with its tests passing and a stop for sign-off:

1. **Processes and connection reuse in one pool, no new behaviour:** supervisor,
   `SO_REUSEPORT`, per-process `gateway_id`, reused connections, span index replaced by
   `gateway.log_object`. Benchmark at 1, 2 and 4 processes; step timings before and
   after.
2. **Instruction store and pool acks:** table, signal plus re-read, heartbeats,
   staleness refusal, pool-wide ack. The new vectors in section 8.
3. **Money-moving rules that need no Anumati:** idempotency key required,
   `action_id` derivation with shared test vectors, `wrong_region` once the
   home-region question is answered.
4. **Wiring `check()`,** after Anumati M1: decider connection, timeout from a
   measurement, GW-11 to GW-14 moving from PENDING to their real expectations.
