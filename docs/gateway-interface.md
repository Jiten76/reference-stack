# Gateway interface (v0.1 draft, under revision)

> Status 2026-12-20: not to be implemented as written. The Anumati session found six
> conflicts with its contract; the owner decides them first, then this draft is revised
> and its version raised.

The MCP gateway is the enforcement point of the reference stack: every agent tool call
passes through it, and a blocked call never leaves. Anumati owns and builds it. This repo
defines the interface so the stack, Yukti (milestone Y1), Sakshi (S1, S2) and Pramana (P1)
can rely on the same records. Test vectors: `gateway/test-vectors.json`. Changes to this
file are versioned; the gateway states which version it implements.

## 1. Request path

1. The agent sends an MCP JSON-RPC `tools/call` to the gateway over HTTP with
   `Authorization: Bearer <Keycloak access token>`.
2. The gateway validates the token against the realm's JWKS (signature, `exp`, `nbf`,
   `iss`, `aud`). An invalid or missing token is blocked with reason `token_invalid`.
3. Identity is the token's `azp` (the Keycloak client the agent authenticated as).
   Capability is the single `cap:<name>` scope on the token. A token carrying zero or more
   than one `cap:` scope is blocked with `capability_ambiguous`. A tool whose required
   capability differs from the token's is blocked with `capability_mismatch`.
4. The gateway asks for decisions, in this order:
   - **Anumati check**, for calls at a money-moving boundary (order submit, wallet spend,
     ACH origination), as Anumati's spec defines it. ALLOW or DENY with Anumati's reason
     code.
   - **Yukti decision**, for every call. The gateway posts one OTLP span describing the
     call (section 3) to Yukti's `/v1/traces` with its own ingest credential and reads the
     decision in the response.
5. Enforcement: the call is forwarded only if every consulted source returns ALLOW.
   A DENY from either source blocks. A Yukti GATE blocks and is recorded as `held` (there
   is no inline human path; release after review is outside v0.1). If a decision source
   cannot be reached or answers malformed, the call is blocked with `decision_unavailable`.
   Fail closed in every case.

## 2. Records the gateway writes

### 2a. Gateway log (independent record)

One JSON object per line, written by the gateway under an identity the agent cannot
assume, to the MinIO bucket `gateway-logs` (Object Lock, compliance mode), one object per
UTC hour: `gateway-logs/<gateway_id>/<YYYY-MM-DD>/<HH>.jsonl`. Required fields:

| Field | Meaning |
|---|---|
| `v` | interface version, `"0.1"` |
| `ts` | UTC time the gateway received the call, RFC 3339 with microseconds |
| `request_id` | gateway-assigned unique id |
| `gateway_id` | which gateway instance |
| `principal` | token `azp` |
| `token_jti` | token `jti` |
| `capability` | the `cap:` scope, without the prefix |
| `tool` | MCP tool name |
| `target` | destination host (or venue id) the call would reach |
| `args_sha256` | sha256 of the canonical JSON of the tool arguments (arguments themselves are not logged) |
| `decisions` | list of `{source: "anumati" or "yukti", verdict, reason, ref}`; `ref` is Anumati's decision-record hash or Yukti's span id |
| `outcome` | `forwarded`, `blocked`, or `held` |
| `block_reason` | set when not forwarded: a reason from section 1, or the deciding source's reason |
| `upstream_status` | HTTP status from the upstream when forwarded, else null |
| `completed_at` | UTC time the upstream answered when forwarded, else null |

A blocked or held call must have `upstream_status: null` and `completed_at: null`. That is
what "verified" means in Yukti Y1: the independent log shows no completed call.

### 2b. Enforcement acknowledgement (to Yukti)

For every Yukti DENY or GATE the gateway enforced, it posts one acknowledgement to Yukti
(endpoint added in Yukti Y1, `POST /v1/enforcement/acks`, gateway ingest credential):

```json
{"v": "0.1", "span_id": "<the span id from section 3>", "request_id": "<gateway request_id>",
 "gateway_id": "<id>", "enforced": "blocked" | "held", "acked_at": "<RFC 3339>",
 "log_object": "gateway-logs/<gateway_id>/<date>/<hour>.jsonl"}
```

Yukti then checks the named log object itself and records `verified` only when that line
shows the call was not completed. A DENY with no acknowledgement within the stack's
timeout, or whose log line is missing or shows a completed call, is recorded as
`enforcement_unconfirmed`. The gateway never sends an acknowledgement for a call it
forwarded.

## 3. The span the gateway sends Yukti

OTLP/HTTP JSON, one span per tool call, `name: "gen_ai.execute_tool"`, with attributes:

| Attribute | Value |
|---|---|
| `gen_ai.agent.name` | token `azp` (the gateway-validated identity) |
| `authenticated_principal` | token `azp` |
| `action` | `tool_call`, `network_egress` or `delegate`, by the tool's declared class |
| `capability` | the token's `cap:` scope |
| `target` or `destination` | the call's destination |
| `gateway.request_id` | gateway `request_id` |
| `gateway.token_jti` | token `jti` |

`spanId` is fresh per call. `traceId` is the agent's run id when the agent supplies one in
the MCP request metadata, else a gateway-generated id.

## 4. Configuration the stack supplies

`KEYCLOAK_ISSUER`, `KEYCLOAK_JWKS_URL`, `YUKTI_URL`, `YUKTI_GATEWAY_TOKEN`,
`MINIO_ENDPOINT`, `MINIO_GATEWAY_ACCESS_KEY`, `MINIO_GATEWAY_SECRET_KEY`,
`GATEWAY_ID`, `GATEWAY_ACK_TIMEOUT_MS`, and a tool table mapping each tool to its
required capability, action class, and upstream.

## 5. What the gateway must prove (tests Anumati owns)

- Every test vector in `gateway/test-vectors.json` gives its expected outcome, log fields
  and acknowledgement.
- No blocked or held call reaches the upstream (a recording upstream counts arrivals; it
  must count zero for every blocked vector).
- Every forwarded and blocked call has exactly one log line; none has two.
- Decision source down: blocked with `decision_unavailable`, never forwarded.
