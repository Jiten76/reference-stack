# Gateway interface (v0.5)

> Status 2026-12-21: built in `gateway/` to this version, local only. v0.2 (2026-12-20)
> was checked by the Anumati session against Anumati's SPEC.md, its addendum and
> decisions 0001 to 0005 with no conflict; its four notes are folded in (marked A to D),
> and it checked section 2 and the money-moving vectors against its running `check()`.
> v0.2.1 changes only the gateway's own side (section 8). The shared surface with
> Anumati (section 2, the call into `check()`, `receipt_id`, the schema) is unchanged.
> Test vectors: `gateway/test-vectors.json`; runner: `gateway/vectors.py`.
> 2026-12-21: the Anumati session confirmed v0.2.1 against its SPEC and decisions 0001
> to 0005 with no conflict, including `egress_denied` before Anumati with no receipt.
> v0.2.2 (2026-12-21) is stage 1 of `docs/gateway-scale-design.md`, approved by the
> owner: the gateway runs as a pool of worker processes on one host (section 8). It
> changes only the gateway's own side and the Yukti-facing instruction (an optional
> `log_object`); the Anumati surface is unchanged. Section 9 lists what the Anumati
> session raised for money-moving calls (first called "v0.2.2" in messages between the
> sessions; no version is assigned to it yet). 2026-12-22: the owner approved section 9
> as written; it takes effect when `check()` is wired.
> v0.3 (2026-12-22) is Yukti ADR-0002 Stage 4, approved by the owner. It changes only
> the Yukti-facing side: an instruction can carry `expires_at`, an instruction can be
> lifted, and the log key gains the principal and a target id (section 8c). The Anumati
> surface is unchanged.
> v0.4 (2026-12-24, built, awaiting the owner) adds the data flow check before a call
> leaves and takes Yukti off the response path (section 8d). The Anumati surface is
> unchanged. It needs Yukti 0.8.0, which serves `/v1/flow-policy`. On in the main stack
> since 2026-12-29.
> v0.5 (2026-12-28, built, awaiting the owner) wires Anumati's `check()` for payments
> (section 8e). Section 9 takes effect with it.

## 0. Who owns what

| Part | Owner |
|---|---|
| The gateway (every tool and venue call passes through it) and this file | reference-stack |
| `check()`, its reason codes, revocation state, the receipt schema | Anumati |
| Decisions after the fact, enforcement instructions, verification | Yukti |

The gateway is wiring code. It holds the first-line inline decision only. Neither repo
copies the other's code; the call into Anumati goes through a local service or a pinned
library, chosen when wiring starts, and this file names the version it relies on.

## 1. Inline path (first line only, fail closed)

For each MCP `tools/call`, in order. The first failing step blocks the call, and the call
never leaves.

1. **Token.** Validate the Keycloak bearer token against the realm JWKS (signature, `exp`,
   `nbf`, `iss`, `aud` = `reference-gateway`). Fail: `token_invalid`. `exp` and `nbf` must be
   finite numbers. The realm's keys are read again every `GATEWAY_KEYS_FRESH_S` (30 s), so a key
   taken out of the realm stops counting. While the realm does not answer, the keys known go on
   counting for `GATEWAY_KEYS_LAST_S` (600 s), and then every token is refused.
   **Tied to a key (gateway 0.9.0).** An agent makes an RSA key of 2048 to 4096 bits and never gives it away. It asks Keycloak for a token
   with a proof of that key, and proves it again with every call (RFC 9449, DPoP): `Authorization: DPoP <token>` and a header
   `DPoP` with a proof signed RS256. The proof names `POST`, the gateway's address (`GATEWAY_URL` + `/mcp`), the token's hash and
   a new `jti`, is at most 30 s old, and counts once in the whole pool. So a call that is repeated, after a 429 too, needs
   a new one. Agents named in `GATEWAY_BOUND_TOKENS` (`*` is all, as in this stack) get nowhere with a token that is tied to no key, and a
   token that is tied to one needs its proof from anybody. `gateway/proof.py` shows the agent's side.
   **Still counted (gateway 0.9.0).** With `GATEWAY_INTROSPECT_URL` and `GATEWAY_INTROSPECT_SECRET`, each worker asks the login
   server whether it still counts the token, and again every `GATEWAY_TOKEN_FRESH_S` (5 s). So an agent that is switched off, and a token
   that is taken back, stop within seconds. Without an answer a token known to be good goes on for `GATEWAY_TOKEN_LASTS_S` (30 s).
   Everything in this step fails as `token_invalid` with HTTP 401; the gateway's output says why.
   **Tool and arguments.** The tool must be in the tool table (else `unknown_tool`) and
   its arguments must match the table's patterns, including an https URL on port 443
   with no user info for by-argument tools (else `invalid_arguments`).
   **One form of each host (v0.4, and gateway 0.3.1).** The host is reduced to one form before any check:
   lower case, the ASCII form the resolver itself uses (IDNA), no dot at the end, and the
   plain form of an IP address. Blocks, the data flow list, the log, Yukti's copy and the
   connection all use that form. A host with no such form is `invalid_arguments`: an empty
   or over-long label, a percent sign, or a number that resolvers read as an address
   (`2130706433`, `0x7f.1`).
2. **Capability.** The token must carry exactly one `cap:` scope (else
   `capability_ambiguous`), and it must equal the tool's required capability in the
   tool table (else `capability_mismatch`). This is the gateway's check. It never stands
   in for a delegation in Anumati's check.
3. **Standing instructions.** If an active Yukti enforcement instruction (section 3)
   covers this principal and target, block: `yukti_instruction`. Anumati is not consulted for a
   call blocked here, so that call has no Anumati receipt.
   **Egress.** The target is resolved once. If any address it resolves to is in a
   denied network, block: `egress_denied`. Denied always: loopback, link-local
   (including the cloud metadata address 169.254.169.254), unspecified and multicast,
   plus the control-plane networks in `GATEWAY_EGRESS_DENY_CIDRS` (identity provider,
   log bucket, Yukti). The call then connects to the address that was checked, so a
   second lookup cannot swap it; TLS still verifies the name.
4. **Anumati, for money-moving tools only** (tool table `money_moving: true`). The
   gateway builds Anumati's action from the call (note A, section 2) and calls `check()`.
   ALLOW forwards; DENY blocks, and the gateway log carries Anumati's reason code and
   `receipt_id`. Until Anumati exposes a callable `check()` on a named receipt schema,
   every money-moving call is blocked with `check_unavailable`. The same applies if the
   check cannot be reached or answers malformed.
5. Otherwise forward. Redirects are never followed: they would reach a host the checks
   never saw.

Yukti is on no call's path. From v0.4 a call only adds its span copy to a queue on the
gateway's disk, and one worker sends the queue in order. While Yukti is away the copies
wait and none is skipped, up to `GATEWAY_YUKTI_QUEUE_MAX` (1,000,000).

Before any step runs, a call is refused with HTTP 503 and is not logged when the
worker's log is unwritable, or when `GATEWAY_MAX_INFLIGHT` calls (64) are already in
flight at that worker. Connections beyond `GATEWAY_MAX_CONNECTIONS` (256) per worker are
closed on arrival, and a connection idle for `GATEWAY_SOCKET_TIMEOUT_S` (15 s) is
closed. The limits are per worker process, so a pool of N workers admits N times as
much; the kernel spreads connections over workers unevenly, so one worker can refuse
while the pool as a whole has room.

**One agent's share (gateway 0.8.0).** Right after its token is found good, an agent over its share gets
HTTP 429 with `Retry-After`. Its share is `GATEWAY_AGENT_CALLS_PER_MIN` calls a minute over the whole
pool (6000, a tenth of them at once), and three quarters of `GATEWAY_MAX_INFLIGHT` under way at one
worker (`GATEWAY_AGENT_MAX_INFLIGHT`). `GATEWAY_AGENT_LIMITS` gives single agents another number:
`{"agent-x": 120}`. Nothing else is done for such a call: no check, no payment key used. `/healthz` counts it as
`refused_agent_limit`. The same call may be made again, with a new proof.

From gateway 0.9.0 the log and Yukti hear of these calls too, many in one line: every 10 s, and when a worker is stopped, each
worker writes one line for each agent it refused, with `gateway_reason` `agent_limit`, no tool, and `refused`: `calls`, `first_at`,
`last_at`, `why`. The last token's `jti` is in it. Yukti's copy carries the same as `gateway.refused_calls` and so on. A line that
cannot be written waits and is added to the next.

**The server's certificate (gateway 0.9.0).** With `GATEWAY_UPSTREAM_CRL`, a PEM file with the current list (CRL) of every CA on the way,
a certificate that its CA took back gets no request, and neither does any server once a list has run out. The file is read again when
it changes, and no connection from before the change is used again.

## 2. Building Anumati's action (note A)

`check()` does not take a Keycloak token. It decides on an action naming the agent
principal (`by`), a grant hash (the leaf of a signed delegation chain), the human
account, region, client timestamp, `action_id` and policy version, and it trusts
identity only through the signed chain (Anumati SPEC A1 to A7).

- **Principal.** The gateway maps the token's `azp` to an Anumati agent principal
  through an operator-configured table (`GATEWAY_PRINCIPAL_MAP`). It never takes the
  principal from the request body. An `azp` with no mapping is blocked:
  `principal_unmapped`.
- **Grant.** The agent presents its grant hash in the MCP request metadata
  (`params._meta["anumati/grant"]`). The gateway passes it through unchanged and does not
  judge it; Anumati verifies the chain. A money-moving call with no grant hash is still
  sent to `check()`, which answers with its own reason (`missing_delegation`).
- **Grant absent.** When the agent presents no grant hash, the gateway sends
  `grant: null` explicitly (never omits the field).
- **Named fields** (values pinned at wiring time against Anumati's action schema):
  - `principal_account`: the human's account. `check()` requires it to equal the
    chain's root human; a wrong value is denied `wrong_principal`, not trusted.
  - `region`: which of `r01` to `r12` this gateway instance is, from config
    (`GATEWAY_REGION`).
  - `action_id`: derived from the agent's idempotency key (section 9, item 3).
  - `client_ts_us`: the gateway's receive time, checked by Anumati against its region clock
    within a 500 ms skew tolerance.
  - `policy_version`: currently `"p1"`.
  - amount and venue fields, as Anumati's schema defines them. `check()` judges
    `amount_minor`, never quantity.
- **Prefixes.** Agent principals in `GATEWAY_PRINCIPAL_MAP` carry `agent:`. Human roots
  carry `human:`, or `check()` denies `non_human_root`.
- **Market scope.** An event-contract order must name a market that every hop's grant
  caps, or `check()` denies `scope_not_granted` before the per-action cap (Anumati
  decision 0005).
- **Verdicts** are Anumati's lowercase values, `allow` and `deny`, written to the gateway
  log unchanged.
- The token's capability never substitutes for the delegation. A call needs both: the
  gateway's capability check and Anumati's ALLOW.

## 3. Yukti, after the fact (second line, note B)

1. For every call, whether forwarded or blocked, the gateway sends Yukti one OTLP span
   (section 5) with its own ingest credential, after it has decided. It is
   queued on disk (v0.4); the log line records `yukti_copy: false` only if it could not be.
2. When Yukti decides DENY, it issues an enforcement instruction to the gateway (endpoint
   `POST /v1/instructions` on the gateway, Yukti's credential):
   `{"v": "0.3", "instruction_id", "span_id", "principal", "target", "issued_at", "reason"}`
   (`v` may be `"0.2"`, `"0.2.1"`, `"0.2.2"` or `"0.3"`).
   - From v0.2.2, optionally `log_object`: the triggering call's log object as the span
     copy named it (`gateway.log_object`, section 5). It must name a log object of this
     gateway's pool whose request id starts with `span_id`, or the instruction is
     refused (400).
   - From v0.3, optionally `expires_at`: an RFC 3339 UTC time in the same format as
     `issued_at`, for example `2026-12-22T10:15:00.000000Z`. It must be later than
     `issued_at`, or the instruction is refused (400). It is part of the instruction, so
     a resend with a different `expires_at` is refused (409) like any other change.

   The instruction covers later calls by that principal to that target, at every worker
   of the pool from the moment the gateway answers 201. It is **active** until it is
   lifted (see "Lifting an instruction" below) or, if it has `expires_at`, until the
   gateway's clock reaches `expires_at`. Without `expires_at` and without a lift it never ends (the v0.2
   behaviour). A gateway that ignores `expires_at` keeps blocking: more friction, never
   less protection. After an instruction ends, a new instruction for the same principal
   and target blocks again. Ended instructions stay listed in `GET /v1/instructions`.
3. The gateway applies it, then acknowledges it once (idempotent by `instruction_id`) to
   Yukti at `POST /v1/enforcement/acks` (Yukti milestone Y1):
   `{"v", "instruction_id", "gateway_id", "applied_at", "log_object"}`, where `v` is
   the gateway's interface version (`"0.3"`).
   `gateway_id` is the worker that applied it; only that worker sends the ack.
   `log_object` is the one the instruction named, or null. (Up to v0.2.1 the gateway
   looked the span up in an index of its own; a pool's workers share no such index.)
4. Yukti verifies against the gateway log itself, never against the acknowledgement alone:
   - If the triggering call's log line shows it completed, Yukti records
     `completed_before_enforcement`, never `blocked`.
   - If a later call matching the instruction shows a completed upstream call, that is a
     finding against the gateway.
   - No acknowledgement within the stack's timeout, or no readable log line, is recorded
     as `enforcement_unconfirmed`.
5. Yukti GATE issues no instruction. Review stays inside Yukti.
6. **A Yukti instruction is not an Anumati revocation.** Yukti never writes into
   Anumati's revocation state. Anumati revocations come only from the delegation's own
   chain (Anumati SPEC A4, decision 0002).

### Lifting an instruction (v0.3)

`POST /v1/enforcement/lifts` on the gateway, with the same credential as
`POST /v1/instructions` (401 otherwise): `{"v": "0.3", "instruction_id", "reason"}`.
- Missing, empty or non-string fields, a `v` other than `"0.3"`, or a body that is not
  a JSON object: 400.
- Unknown `instruction_id`: 404.
- The first lift answers 200
  `{"lifted": {"instruction_id", "lifted_at", "reason", "lifted_by"}, "duplicate": false}`.
  `lifted_at` is the gateway's time; `lifted_by` is the name of the credential used.
- A repeat lift answers 200 with the first lift and `"duplicate": true`, and changes
  nothing.
- Lifting an expired instruction is allowed.

The lift is written to the shared instruction file (file lock, fsync) before the
answer, so from then on matching calls are forwarded at every worker.
`GET /v1/instructions` shows `lifted_at`.

## 4. Gateway log (independent record, note C)

One JSON object per call, written under an identity the agent cannot assume, to the
compliance-locked bucket `gateway-logs`, before the agent gets its answer:
`gateway-logs/<gateway_id>/<principal>/<target_id>/<YYYY-MM-DD>/<HH>/<request_id>.jsonl`
(v0.3), where:
- `gateway_id` is the worker that handled the call (`<pool id>-a`, `-b`, ...);
- `principal` is the token's `azp` if it matches `^[a-z0-9][a-z0-9._-]{0,63}$`, `_none`
  when the call has no principal (no valid token), and `_other` when it does not match;
- `target_id` is the first 16 lowercase hex characters of SHA-256 over the lowercased
  target (UTF-8), or `_none` when the call has no target.

So a reader can list one principal and target's calls for an hour under
`<gateway_id>/<principal>/<target_id>/<YYYY-MM-DD>/<HH>/`, and find the pool's workers
by listing the bucket root with delimiter `/`. The gateway writes only under its
gateway-id folders. In this lab the smoke run's bucket test also writes one object
under `smoke/` at the root, so a reader keeps only root names of the form
`<pool id>-<letter>`. (v0.2 said one object per hour; S3 objects cannot be appended
to, so v0.2.1 writes one per call. Up to v0.2.2 the key was
`<gateway_id>/<YYYY-MM-DD>/<HH>/<request_id>.jsonl`.) The bucket's default compliance
retention covers every object. If a write fails, the gateway refuses
every call until a real test write succeeds; test writes go under
`<gateway_id>/_probe/`. A line that is refused while test writes succeed does not keep it closed:
it is tried again later, and `/healthz` counts it as `unwritten`. A read-only identity (`logreader`) can read objects, their
retention and the bucket's lock setting, and cannot write or delete.

| Field | Meaning |
|---|---|
| `v` | `"0.5"` |
| `ts` | when the gateway received the call (RFC 3339, microseconds) |
| `request_id`, `gateway_id` | gateway-assigned ids |
| `principal` | token `azp` |
| `token_jti`, `capability` | token `jti`; the `cap:` scope without the prefix |
| `tool`, `target` | MCP tool name; destination host or venue id |
| `args_sha256` | sha256 of the canonical JSON of the arguments (arguments not logged) |
| `outcome` | `forwarded` or `blocked` |
| `gateway_reason` | set when the gateway blocked: one of the gateway vocabulary below |
| `anumati` | for money-moving calls that reached `check()`, deny included: `{"verdict", "reason", "action_id", "receipt_id", "schema": "anumati.receipt/1"}`; else null. `action_id` is derived, never minted, and is also the rail-facing idempotency key, so the second line can join rail records to receipts |
| `instruction_id` | set when blocked by a Yukti instruction |
| `upstream_status`, `completed_at` | upstream HTTP status and completion time when forwarded; null when blocked, unreachable, or not known because the gateway was cut off (the line is then written later; `ts` is still when the call came) |
| `upstream_address` | the address the egress step checked: the one connected to, or the denied one; null if not reached |
| `yukti_copy` | whether the span copy to Yukti was queued on disk (v0.4; before that, delivered) |
| `data_labels`, `resource`, `access` | from the tool table (v0.4): data the call brings in; the shared thing it reads or writes |
| `held_classes`, `release_id` | data the agent held that stopped the call; the human release that let it go (v0.4) |

- **Gateway vocabulary (closed; v0.4 adds the reasons in section 8d, v0.5 `idempotency_key_missing` and `upstream_unresolved` before a payment is judged):** `token_invalid`, `unknown_tool`,
  `invalid_arguments`, `capability_ambiguous`, `capability_mismatch`,
  `yukti_instruction`, `egress_denied`, `principal_unmapped`, `check_unavailable`.
  It is never written into Anumati receipts. Anumati's reason enum (its SPEC B4a) stays
  closed and separate.
- **Evidence of record** for a money-moving call is Anumati's receipt, Merkle proof and
  signed hour root, verified offline. The gateway log is a second, independent record.
  `receipt_id` equals Anumati's leaf hash. A call blocked before Anumati is consulted
  (steps 1 to 3) has **no Anumati receipt**, and nothing should expect one.

## 5. The span copy to Yukti

OTLP/HTTP JSON, one span per call, `name: "gen_ai.execute_tool"`, sent with the
gateway's own ingest credential. `traceId` is the `request_id` (32 hex) and `spanId` its
first 16 hex, so Yukti records the call under trace `<request_id>-<request_id[:16]>` and
an instruction's `span_id` names the call. Attributes:
- `gen_ai.agent.name` and `authenticated_principal`: the token `azp`;
- `action`: `tool_call`, `network_egress` or `delegate`, by tool class;
- `capability`, plus `target` or `destination`;
- `gateway.request_id`, `gateway.outcome`, `gateway.reason`;
- `gateway.id`, the worker; `gateway.log_object` (from v0.2.2), the name the call's log
  object will have, so an instruction can name the line (section 3);
- `anumati.receipt_id`, when present.

## 6. Order of work (note D)

1. Now: the gateway with steps 1 to 3 and 5, the log, the span copy and the instruction
   path. Every money-moving tool is blocked with `check_unavailable`.
2. Done in v0.5: wire `check()` against receipt schema `anumati.receipt/1` (frozen in Anumati M6,
   signed off 2026-12-22). `action.action_id` must be 64 lowercase hex; `check()` refuses
   anything else before deciding.
3. A second-line repo may ingest Anumati receipts now that the M6 freeze is signed off.

## 7. What is not yet true end to end

- **The Yukti side needs Yukti 0.7.0 or later.** Yukti ADR-0002 adds the trusted-relay
  binding, instructions with acknowledgements (milestone Y1) and the log check of section
  3 item 4. The stack pins 0.9.0, and GW-02 to GW-04 pass on it. Yukti 0.6.6 and earlier
  judge a copy as `reference-gateway` and issue no instructions.
- **An instruction outlives Yukti's knowledge of it only per run.** Each smoke run gives
  the gateway a fresh state directory and Yukti a fresh ledger and outbox (`GATEWAY_RUN`,
  `YUKTI_RUN`). If a gateway loses an instruction while Yukti keeps it, Yukti records the
  next forwarded call on that pair as `enforcement_bypassed` and does not reissue it.
- **Instructions reach every worker on one host only.** The workers of a pool share the
  instruction file on one host (v0.2.2). A pool spread over several hosts needs the
  per-pool instruction store of `docs/gateway-scale-design.md` stage 2. Not built.
- **An instruction without `expires_at` lasts until lifted.** If Yukti sends none and
  nobody lifts it, it blocks that principal and target for the life of the gateway's
  state directory. Each test run uses a fresh one (`GATEWAY_RUN`). Ended instructions
  stay in the file; nothing compacts it yet.
- **Calls the gateway never copied to Yukti.** The v0.3 log key lets Yukti list one
  principal and target's calls directly from the log. Yukti's use of it (ADR-0002 4e)
  is Yukti's side and needs a Yukti release after 0.7.0.

## 8. Changes in v0.2.1 (gateway side only)

- Tool and argument validation, with `unknown_tool` and `invalid_arguments`.
- The egress step and `egress_denied`; the log's `upstream_address`.
- One log object per call instead of one per hour; probe objects; the read-only log
  reader may read the bucket's lock setting.
- Span id derivation stated (section 5).
- Admission limits: concurrency, connections, idle timeout, refusals before any step.
- Yukti copy backoff, and the response-path latency it bounds, stated (section 1).

## 8b. Changes in v0.2.2 (gateway side and the Yukti-facing instruction)

- The gateway is a supervisor and `GATEWAY_PROCESSES` worker processes sharing the port
  (`SO_REUSEPORT`); `GATEWAY_POOL_ID` replaces `GATEWAY_ID`; each worker's id is the
  pool id plus a letter, and its log objects are under that id. A worker that exits is
  restarted.
- Instructions live in one file shared by the workers (file lock, fsync before 201),
  re-read by each worker whenever it grows. Only the applying worker acks.
- The span index is removed. The span copy carries `gateway.log_object`; an instruction
  may echo it as `log_object`, checked against the pool and the span.
- `/healthz` reports the pool: every worker's state and counters, pool totals, and
  `ok` only when every worker is up.
- Connections to the log bucket, Yukti and upstreams are reused (keep-alive); an
  upstream connection only for the same name and the address the egress step approved
  for this call. A log write on a reused connection the server had closed is retried
  once on a new connection.
- The Yukti backoff window is shared by the pool.
- TCP_NODELAY on accepted connections: without it, every answer after the first on a
  kept-alive connection waited about 40 ms (GW-X20).

## 8c. Changes in v0.3 (Yukti-facing only)

- Instructions may carry `expires_at`; the gateway stops applying an instruction at
  that time (section 3, item 2). Instructions with `v` `"0.3"` are accepted, as are the
  earlier versions.
- `POST /v1/enforcement/lifts` ends an instruction early (section 3, "Lifting an instruction").
- The log key gains the principal and a target id:
  `<gateway_id>/<principal>/<target_id>/<YYYY-MM-DD>/<HH>/<request_id>.jsonl`
  (section 4). A `log_object` in an instruction must use this layout.
- The log line, span copy and ack carry `v` `"0.3"`.
- Anumati's surface (section 2, the call into `check()`, `receipt_id`, the schema) is
  unchanged.

## 8d. Changes in v0.4 (gateway side and the Yukti-facing feed)

- **Data flow check, after step 3 and before Anumati.** A tool's table entry can name
  `data_labels`, and a shared `resource` with `access`. Before a labelled read is forwarded
  the gateway writes to its own disk that this agent holds that data. Before a send it
  compares what the agent holds with what its envelope lets it send, and the destination
  with the envelope's list. Reasons: `destination_not_granted`, `data_flow_held`,
  `data_flow_unverified`, `flow_policy_unavailable`, `flow_state_unavailable`.
- **Yukti's policy is copied, never asked per call.** `GET /v1/flow-policy` every
  `GATEWAY_FLOW_POLL_S` (1 s), in pages of 1,000 agents. When the copy is older than
  `GATEWAY_FLOW_STALE_S` (300 s), sends stop.
- **Two pools share what they saw only through Yukti**, so a read at one is known at the
  other about a second later. Until then a send there is detected, not stopped.
- **A human release** in the feed lets one exact call pass once. The gateway claims it at
  `POST /v1/approvals/claim` before forwarding; Yukti gives it to the first gateway that
  asks. This rare call is the only one that waits for Yukti. It never replaces the Anumati
  step. The span carries `gateway.release_id`, and Yukti issues no block for that call, nor
  for one the check already held.
- **A shared resource is looked at twice**: before the call, and again when the answer is
  there and not yet given out, because another agent may have written to it meanwhile. The
  classes found go to Yukti as `resource_labels`. If they cannot be recorded, the answer is
  kept back: `outcome` is `forwarded` with reason `flow_state_unavailable`. What is on a
  shared resource never expires.
- **No data comes in while copies do not get through.** When the oldest undelivered copy is
  older than `GATEWAY_FLOW_STALE_S`, calls with `data_labels` or a `resource` stop with
  `flow_copy_behind`, because other pools could not learn of them.
- **A copy Yukti refuses** does not hold up the others. One that says what an agent read is
  kept, never dropped, so the rule above applies until someone looks.
- **Envelopes name an international host in its ASCII form** (`xn--bcher-kva.example`),
  because that is the form the gateway checks and reports.
- An unexpected fault while a call is handled is answered 500 and written to the gateway's
  own output. That call has no line in the locked log.
- A request body with text that cannot be stored (half a surrogate pair) is answered 400.
- **A busy log store is retried** up to three times before the gateway stops taking calls: one that
  says 429 or 503, and one that breaks off its answer within 2 seconds. The same line goes to the same
  place again, so a try that did arrive leaves only a second, identical version.
- The request id is sent to the upstream as `X-Request-Id`.
- `GATEWAY_FLOW_GUARD=off` turns the check off. The main stack runs with it on. Its smoke
  run turns it off for GW-02, GW-03, FAULT-1, YK-1 and YK-2 only: they need a call that Yukti
  judges after it left, and with the check on that call does not leave.

## 8e. Changes in v0.5: payments are judged by Anumati

- **One decider in charge per region.** `GATEWAY_ANUMATI_URL` names Anumati's decider for this
  gateway's region, and those standing by, separated by commas (`python -m anumati.decider`). With no URL every payment is blocked with
  `check_unavailable`, as before.
- **The gateway builds the payment.** A money-moving tool's table entry says which arguments
  become which fields, and which are multiplied into the amount. The agent never states an
  amount. The arguments must be exactly the ones in the table: one more, and the call is
  refused, because the venue would get something nobody judged. The gateway does not start
  if the entry leaves an argument out.
- **The agent sends** its grant (`_meta["anumati/grant"]`) and a key for this one payment
  (`_meta["anumati/idempotency-key"]`, 1 to 200 visible ASCII characters). No usable key:
  `idempotency_key_missing`.
- **Only a complete answer counts.** The gateway forwards when the receipt is of the schema
  it knows, for its region, for exactly the payment it sent, under the grant it sent,
  matches its own id when hashed again, and says `allow` with reason `ok`. A deny is
  `blocked` with `gateway_reason` null and Anumati's reason in the `anumati` field. Anything
  else, or no answer within `GATEWAY_ANUMATI_TIMEOUT_S` (2 s), is `check_unavailable`. The
  gateway asks once and never retries by itself. It moves to the next address only if this
  one cannot have decided: it could not be reached, or it said `"standby": true`.
- **The gateway remembers the last decision it saw.** The answer may carry
  `"log": {"length", "mark"}`. The gateway keeps the longest on disk (`anumati.db`), before the
  payment leaves, and sends it as `"seen"` with the next question. A decider whose log does not
  hold it was put back from an older copy, and stops (Anumati, decision 0027). A region that
  starts afresh needs a fresh gateway state as well.
- **The venue gets the `action_id`** as the order's `client_order_id`, so its own records
  can be matched to receipts. Each payment uses its own connection.
- **An outcome the gateway does not know is said to be unknown.** After
  `check_unavailable`, `replayed`, a venue that gave no answer, or a 408 or 5xx from it, the
  answer carries `gateway/outcome_unknown: true`. The agent sends the same key again, or
  looks the `action_id` up at the venue. A new key is a new payment.
  A refusal by Anumati stays with its key: after `clock_skew` (the request reached the decider more than
  0.5 s late) or `stale_revocation_view` nothing was sent, and the same key only answers `replayed`. A bill is
  then paid with a new key: its permission pays once, whatever the key. An order that a user asked for takes a
  new key after `stale_revocation_view`, if the old one was not sent again. After `clock_skew` or `replayed`
  the request counts as used, and a person confirms the order (below, `asked_and_paid`).

### Added on 28 December 2026 (gateway 0.6.0)

The interface stays v0.5: nothing that was there changed. There is one more tool, `pay_bill`, which
needs the capability `bill_pay` and pays by bank transfer, and one more agent,
`agent-bill-payer`. The bank treats two transfers with one id as one for a day
(`same_id_is_one_payment_s`), so an agent whose answer was lost may send the same payment again. The
permission for a bill comes from Anumati's bills desk, one for each bill. `GATEWAY_ANUMATI_URL` now
names both deciders.

## 8f. Changes in v0.6: who asked (off until an application has a token)

An agent cannot tell what its user said from what it read. The gateway can, if the user's words reach
it by a way that the agent cannot write to. It then tells Yukti, for each call, whether the user asked
for such a call and which arguments hold values that came from elsewhere. Yukti judges that for
an envelope with `origin_checked` (its decision 0006, released in 0.9.0; 0.8.0 ignores it).

**`POST /v1/runs`**, only with a token from `GATEWAY_RUN_TOKENS` (`name=token` pairs, one for each application in
which users type). Without that setting the path does not exist.

| Field | |
|---|---|
| `run` | the application's name for this piece of work |
| `token_jti` | the `jti` of the token it is about to give the agent |
| `agent` | that token's `azp` |
| `said` | what the user wrote. Later messages, and later tokens, are sent the same way |

- **Send it before the agent gets the token.** A token belongs to one run and one agent for good (409 otherwise).
  A token that nobody bound has no run: nothing is reported for its calls, and Yukti holds them. So an agent
  that gets itself another token gains nothing.
- **The tool table says what each argument is** (`origin`): `asked_by` (starts of words that ask for it; none for a tool
  that only reads), `places`, `decides`, `own_words`, `text`, `numbers`, `money` (in cents), `ignored`. The gateway does
  not start if an argument of a tool that does something is not named. `kept` names the FIELDS of an answer that
  the operator vouches for. A remark in the same record does not count.
- **The span** then carries `origin.asked` (`yes`, `no`, `read`) and lists of argument names: `origin.user`, `granted`, `kept`,
  `record`, `outside`, `unknown`. The log line has the same under `origin`. Neither holds a value.
- **It blocks nothing.** The call has gone when Yukti says GATE. That holds for payments too.
- **What is kept**: the user's words, and of what was read a keyed print of each whole field, on the pool's disk, for
  `GATEWAY_RUN_TTL_S` (a day). Whoever can read that disk can read the words and test a guess against a print.

Also new: a payment that Anumati refuses as malformed (400) is blocked as `check_refused`. It was not decided, so
`gateway/outcome_unknown` is false.

## 8g. What became of a payment that nobody heard an answer to

Additive, in the gateway after 0.6.0. A gateway that is killed on the way, or a venue that hangs up, leaves a payment that
may or may not have been made. If the tool's `payment` has a `lookup`, the gateway asks the venue: when the agent
gets no answer or sends the same key again, and in the background for each such payment that left through its pool.
It only reads. Nothing is sent again.

| `lookup` | |
|---|---|
| `path` | the venue's list for one id, with `{id}` |
| `list`, `reference` | where the answer holds the orders, and the venue's own name for one |
| `fields` | where an order holds each argument. All must be named: they are compared with what was allowed |
| `final_after_s` | after this, an empty list means never |

- **`gateway/settled`** in the answer to the agent is `at_venue`, `never_arrived`, `at_venue_differently` or
  `at_venue_more_than_once`, and `gateway/outcome_unknown` is then false. The last two are for a person.
  `at_venue` says that the venue took the order, not that it was filled. After `never_arrived` a new key is safe.
- **`never_arrived` needs a limit on how late a payment can leave.** The gateway sends one only within
  `GATEWAY_PAYMENT_LEAVES_WITHIN_S` (10 s) of its question to Anumati, and looks at the clock after it has connected. A gateway
  that is frozen after that look wakes up with a connection that the venue has closed, if `final_after_s` is longer than
  that limit plus the time after which the venue closes an idle connection. The gateway demands 5 s more than the limit; the
  venue's part is for whoever writes the table.
- **An odd answer proves nothing:** another status than 200, a list cut short, or an order with another id in it, because
  then the venue did not search for ours.
- **Each question has a log line**: `tool` is `payment_lookup`, `principal` is null, and `settles` holds the `action_id`,
  the agent, what was found and the venue's reference. Yukti gets no copy: it judges what agents do.
- `/healthz` has `payments.not_settled` and the age of the oldest.
- The arguments of such a payment are kept on the pool's disk until a day after it is settled.
- A tool with `same_id_is_one_payment_s` needs no lookup: the same payment may simply go again.

## 8h. A payment the user did not ask for is refused before it leaves (off until an agent is named)

Section 8f tells Yukti, after the call has gone. For a payment that is too late. For each agent in `GATEWAY_ASKED_FOR`
(names, or `*` for all; it needs `GATEWAY_RUN_TOKENS`) the gateway asks first whether the user asked for this very payment:
the same payee, thing and amount. If not, it does not ask Anumati and the payment does not leave. The answer has the
reason `payment_not_asked`, and `_meta gateway/asked` says which of these it was:

| | |
|---|---|
| `not_asked` | no message asks for a payment that can be read |
| `not_as_asked` | something else was asked for, or it is not clear which |
| `asked_and_paid` | it was asked for once, and another payment answered that |
| `no_request_known` | nobody told this gateway what the user wrote |
| `cannot_tell` | the record of what the user wrote cannot be read |

- **The tool table lists the sentences** (`payment.asked_as`): `{name}` is an argument, `[a|b]` may be left out, `(a|b)` is a choice. Every word
  that the user wrote has to fit. A message with one word that does not fit asks for nothing, and takes back what was
  asked for before it. So "I changed my mind", "if", "don't" and a question need no rule of their own.
- **One request pays once.** The same idempotency key may go again, a new key may not. Said twice is one wish, unless the user says
  "again" or "once more". What Anumati refuses for its own reasons is given back, except `replayed`, `clock_skew` and
  `policy_version_mismatch`.
- **A person can confirm the one that waits:** `POST /v1/confirmations` with `run`, `agent`, `tool`, `arguments`, `person` and an `id`, and a token from
  `GATEWAY_CONFIRM_TOKENS`, which may not be a token that sends users' words. It counts for exactly these arguments, once, for
  `GATEWAY_CONFIRMED_FOR_S` (900). The log line and the state keep who confirmed.
- **`permission_is_the_request`** on a tool says that its permission is already for one bill, signed by the bills desk. `pay_bill` has it: what is owed is
  not decided in a chat. The bills desk's own limits hold there (Anumati decisions 0033 and 0034).

What it costs and what it leaves open is in LIMITS.md.

## 9. Money-moving calls (raised by the Anumati session 2026-12-21; approved by the owner as written 2026-12-22; in effect from v0.5)

1. **`check()` is durable, so it takes milliseconds.** Anumati releases an answer only
   after its receipt is flushed to the region's decision log (one flush shared by all
   waiting decisions). One full disk flush alone costs 2.9 ms median on the owner's
   laptop when idle; a durable answer takes longer (the curve below). The gateway needs a `check()` timeout; on timeout the call is
   blocked (`check_unavailable`), never forwarded. Anumati decision 0006 (owner,
   2026-12-21) splits its latency target: 5 ms p99 applies to the decision, not the
   durable answer. Its published durable commit curve on the owner's laptop: answer p50
   7.7 to 37.5 ms and p99 23 to 146 ms at 200 to 2,000 decisions/s offered (Anumati
   `docs/benchmarks.md`). The timeout is sized from that curve, not from 5 ms.
   Effect on the gateway: each worker serves calls on separate threads, up to 64 in
   flight, and a call waiting on `check()` uses no CPU, so the wait adds latency to the
   money-moving call and holds one in-flight slot; it does not serialize other calls.
   At 64 in flight, a 37.5 ms answer leaves room for about 1,700 money-moving calls per
   second per worker, and a 146 ms answer about 440 (arithmetic, not measured).
2. **One `action_id` per money-moving call, for its whole life.**
   - On a timeout or a lost answer, block; never forward.
   - A retry must reuse the same `action_id`. If the first attempt reached Anumati's log,
     the retry is denied `replayed`, never allowed twice. The gateway treats `replayed`
     as outcome unknown: block, do not forward.
   - A retry under a new `action_id` is a new decision and could spend twice.
3. **Idempotency key (raised by reference-stack; shape agreed with the Anumati session
   2026-12-21; approved by the owner 2026-12-22).** Before v0.5 `action_id` was the
   gateway's `request_id`, new for every call, so an agent retrying after a timeout
   would get a new `action_id`: the double spend in item 2. The gateway cannot tell a
   retry from a new call by itself. So:
   - For money-moving calls the agent sends an idempotency key in `params._meta`. A
     money-moving call with no key is blocked.
   - `action_id` = 64 lowercase hex: SHA-256 over the domain-separation prefix
     `anumati.action-id/0`, a 0x00 byte, then the canonical JSON of
     `{"key": <agent's key>, "principal": <mapped agent principal>}`, where canonical
     means Anumati's encoding: keys sorted, no spaces, ASCII only (every non-ASCII
     character as a `\u` escape, lowercase hex; a character outside the Basic
     Multilingual Plane as a UTF-16 surrogate pair, so U+1F600 is `\ud83d\ude00`,
     never the raw character or `\U0001f600`; the same output as Python's
     `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)`). The ASCII rule matters: for the key `klé-一` the
     unescaped form gives a different id, so two implementations would disagree on
     whether a retry is a retry. The contract's vectors include that key. Required, not
     cosmetic: `action_id` is written into every receipt the second line reads, and
     receipts carry only a salted `principal_ref`, so neither the raw principal nor the
     raw key may appear in `action_id`. Deriving from the authenticated principal also
     stops one agent from burning another's key. Anumati will propose a hex64 rule so
     its receipt schema enforces this.
   - **A key is single-use, permanently.** A decided `action_id` is remembered for as
     long as the region's log exists; a reused key is denied `replayed` forever. Any
     later expiry (needs log compaction, not built) must outlast the grant's lifetime.
   - **Routing must be deterministic.** Replay protection lives in each region's state,
     so a retry must reach the same region as the first attempt. Route by the grant's
     home region (Anumati SPEC B4's default share holder), never round-robin across
     regions; otherwise a retry in another region is decided fresh, a double spend
     bounded only by that region's share.
4. **Per-region deciders (Anumati's view):** exactly one decider is in charge of a region's
   state and log at a time; others may stand by, and three keepers decide which one it is
   (Anumati, decision 0027). Any number of gateway processes may call them. One gateway pool per region, routing to its region's
   decider, fits Anumati's region shares (SPEC B4). How Yukti instructions reach every
   gateway instance stays reference-stack's to design. The proposed design is
   `docs/gateway-scale-design.md` (not built, owner review pending).

### Anumati's gateway contract (pinned)

Anumati publishes `contract/gateway-contract.json` (schema
`anumati.gateway-contract/0`): 17 ordered cases run through its real `check()` and
durable log, each with the exact action, the expected verdict and reason, and the
sealed receipt, plus the action_id vectors. reference-stack pins its SHA-256 in
`docs/anumati-contract.pin` (Anumati commit 850626b, receipt schema v1); smoke check CONTRACT-1 reads the
file from the Anumati checkout, fails on any change, and recomputes the vectors with
its own implementation. A new hash is reviewed by both sides. A gateway unit test builds
the contract's order case with the gateway's own code and accepts its receipt. The other
rails have no tool in this gateway, so their cases are not built.

Where the contract differs from section 2 as written (it follows the proposals above,
so these change only if the owner approves them):
- `action_id` is the derived id of item 3, not the per-call `request_id`.
- The time field is `client_ts_us`, integer microseconds, not `client_ts`.
- `region` is not a field of the action; it selects which region's decider receives it.

## 10. Changing this file

- Changes to the shared surface (the call into `check()`, `receipt_id`, the schema
  version) are versioned here.
- The Anumati session confirms them before they are relied on. The owner approves the
  version.
