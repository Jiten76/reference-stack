# reference-stack

Reference stack, production-equivalent components, laboratory scale. It wires the
portfolio's tools to real identity, storage, telemetry and policy components with one
command, and proves each piece does its job. It holds no product logic.

```sh
sh scripts/smoke.sh
```

That generates local secrets (`.env`, never committed), starts the stack, and runs the
checks. Each check states what it proves:

| Check | Proves |
|---|---|
| PG-1, PG-2 | each service has its own database role, and one cannot open the other's database |
| KC-1 to KC-4 | an agent's token carries exactly the capability it asked for and was granted, signed by the realm key; no grant, no capability; wrong secret, no token |
| S3-1 to S3-4 | logs go to a compliance-locked bucket that neither the log writer nor root can delete from, and the agent identity cannot write to it at all |
| OT-1 to OT-5 | a span sent through the OpenTelemetry collector reaches Yukti, which judges it against the agent's registered envelope; identity comes from the credential, not the span |
| GW-1 | PENDING: a Yukti DENY enforced at a gateway and verified against the gateway's own log |

Components and pinned versions: [VERSIONS.md](VERSIONS.md). What this is not:
[LIMITS.md](LIMITS.md). Design: [DESIGN.md](DESIGN.md). Gateway interface draft:
[docs/gateway-interface.md](docs/gateway-interface.md).
