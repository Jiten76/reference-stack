# Gateway interface (v0.2, draft for owner approval)

> Status 2026-12-20: v0.2 replaces v0.1. The Anumati session checked the split below
> against Anumati's SPEC.md, its addendum and decisions 0001 to 0005 and found no
> conflict; its four notes are folded in (marked A to D). Not built until the owner
> approves. Test vectors: `gateway/test-vectors.json`. Section 2 and the money-moving
> vectors were then checked by the Anumati session against its running `check()`.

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
   `nbf`, `iss`, `aud` = `reference-gateway`). Fail: `token_invalid`.
2. **Capability.** The token must carry exactly one `cap:` scope (else
   `capability_ambiguous`), and it must equal the tool's required capability in the
   tool table (else `capability_mismatch`). This is the gateway's check. It never stands
   in for a delegation in Anumati's check.
3. **Standing instructions.** If a Yukti enforcement instruction (section 3) covers this
   principal and target, block: `yukti_instruction`. Anumati is not consulted for a
   call blocked here, so that call has no Anumati receipt.
4. **Anumati, for money-moving tools only** (tool table `money_moving: true`). The
   gateway builds Anumati's action from the call (note A, section 2) and calls `check()`.
   ALLOW forwards; DENY blocks, and the gateway log carries Anumati's reason code and
   `receipt_id`. Until Anumati exposes a callable `check()` on a named receipt schema,
   every money-moving call is blocked with `check_unavailable`. The same applies if the
   check cannot be reached or answers malformed.
5. Otherwise forward.

Yukti is not on the inline path. A Yukti outage stops no call and adds nothing to
Anumati's 5 ms p99 budget.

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
  - `action_id`: unique per region; the gateway `request_id`.
  - `client_ts`: the gateway's receive time, checked by Anumati against its region clock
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
   (section 5) with its own ingest credential, after it has decided. Delivery failure
   never changes the call's outcome; the log line records `yukti_copy: false`.
2. When Yukti decides DENY, it issues an enforcement instruction to the gateway (endpoint
   `POST /v1/instructions` on the gateway, Yukti's credential):
   `{"v": "0.2", "instruction_id", "span_id", "principal", "target", "issued_at", "reason"}`.
   It covers later calls by that principal to that target.
3. The gateway applies it, then acknowledges it once (idempotent by `instruction_id`) to
   Yukti at `POST /v1/enforcement/acks` (Yukti milestone Y1):
   `{"v": "0.2", "instruction_id", "gateway_id", "applied_at", "log_object"}`.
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

## 4. Gateway log (independent record, note C)

One JSON object per line, written under an identity the agent cannot assume, to the
compliance-locked bucket `gateway-logs`, one object per UTC hour:
`gateway-logs/<gateway_id>/<YYYY-MM-DD>/<HH>.jsonl`.

| Field | Meaning |
|---|---|
| `v` | `"0.2"` |
| `ts` | when the gateway received the call (RFC 3339, microseconds) |
| `request_id`, `gateway_id` | gateway-assigned ids |
| `principal` | token `azp` |
| `token_jti`, `capability` | token `jti`; the `cap:` scope without the prefix |
| `tool`, `target` | MCP tool name; destination host or venue id |
| `args_sha256` | sha256 of the canonical JSON of the arguments (arguments not logged) |
| `outcome` | `forwarded` or `blocked` |
| `gateway_reason` | set when the gateway blocked: one of the gateway vocabulary below |
| `anumati` | for money-moving calls that reached `check()`: `{"verdict", "reason", "receipt_id", "schema": "anumati.receipt/0"}`; else null |
| `instruction_id` | set when blocked by a Yukti instruction |
| `upstream_status`, `completed_at` | upstream HTTP status and completion time when forwarded; null when blocked |
| `yukti_copy` | whether the span copy to Yukti was delivered |

- **Gateway vocabulary (v0.2, closed):** `token_invalid`, `capability_ambiguous`,
  `capability_mismatch`, `principal_unmapped`, `yukti_instruction`, `check_unavailable`.
  It is never written into Anumati receipts. Anumati's reason enum (its SPEC B4a) stays
  closed and separate.
- **Evidence of record** for a money-moving call is Anumati's receipt, Merkle proof and
  signed hour root, verified offline. The gateway log is a second, independent record.
  `receipt_id` equals Anumati's leaf hash. A call blocked before Anumati is consulted
  (steps 1 to 3) has **no Anumati receipt**, and nothing should expect one.

## 5. The span copy to Yukti

OTLP/HTTP JSON, one span per call, `name: "gen_ai.execute_tool"`. Attributes:
- `gen_ai.agent.name` and `authenticated_principal`: the token `azp`;
- `action`: `tool_call`, `network_egress` or `delegate`, by tool class;
- `capability`, plus `target` or `destination`;
- `gateway.request_id`, `gateway.outcome`, `gateway.reason`;
- `anumati.receipt_id`, when present.

## 6. Order of work (note D)

1. Now: the gateway with steps 1 to 3 and 5, the log, the span copy and the instruction
   path. Every money-moving tool is blocked with `check_unavailable`.
2. After Anumati's M1 is complete: wire `check()` against schema `anumati.receipt/0`,
   named here.
3. Anything a second-line repo ingests from Anumati receipts waits for Anumati's M6
   freeze (`anumati.receipt/1`).

## 7. Changing this file

- Changes to the shared surface (the call into `check()`, `receipt_id`, the schema
  version) are versioned here.
- The Anumati session confirms them before they are relied on. The owner approves the
  version.
