# reference-stack

Reference stack, production-equivalent components, laboratory scale. It wires the
portfolio's tools to real identity, storage, telemetry and policy components with one
command, and proves each piece does its job. It holds no product logic.

```sh
sh scripts/smoke.sh
```

That generates local secrets (`.env`, never committed), starts the stack, and runs the
checks, about 8 minutes (one check waits for a token to really expire). Each check states
what it proves:

| Check | Proves |
|---|---|
| PG-1, PG-2 | each service has its own database role, and one cannot open the other's database |
| KC-1 to KC-4 | an agent's token carries exactly the capability it asked for and was granted, signed by the realm key; no grant, no capability; wrong secret, no token |
| S3-1 to S3-4 | logs go to a compliance-locked bucket that neither the log writer nor root can delete from, and the agent identity cannot write to it at all |
| OT-1 to OT-5 | a span sent through the OpenTelemetry collector reaches Yukti, which judges it against the agent's registered envelope; identity comes from the credential, not the span |
| S3-5 | the read-only log reader can read logs, their retention and the bucket's lock setting, and cannot write or delete |
| UNIT-1 | gateway unit tests: the span index stays bounded, instruction lookup, egress address rules, TLS context reuse, Yukti backoff |
| NET-1 | the stand-in for the outside world cannot reach the control plane; the gateway can |
| GW-00 to GW-14 | the agreed gateway vectors (`gateway/test-vectors.json`); six are PENDING on Yukti and Anumati work, see LIMITS.md |
| GW-X1 to GW-X17 | further gateway checks: bad tokens, unknown tools, bad arguments, egress into the control plane or cloud metadata, keep-alive, malformed requests, idle and excess connections, concurrency limit, Yukti backoff |

Load benchmark (separate, not part of the smoke run):

```sh
docker compose --profile bench run --rm -T --no-deps bench 2000 16
```

Components and pinned versions: [VERSIONS.md](VERSIONS.md). What this is not:
[LIMITS.md](LIMITS.md). Design: [DESIGN.md](DESIGN.md). Gateway interface:
[docs/gateway-interface.md](docs/gateway-interface.md).
