# reference-stack

Reference stack, production-equivalent components, laboratory scale. It wires the
portfolio's tools to real identity, storage, telemetry and policy components with one
command, and proves each piece does its job. It holds no product logic.

```sh
sh scripts/smoke.sh
```

That generates local secrets (`.env`, never committed), starts the stack, and runs the
checks, about 12 minutes (one check waits for a token to really expire). Each check states
what it proves:

| Check | Proves |
|---|---|
| PG-1, PG-2 | each service has its own database role, and one cannot open the other's database |
| KC-1 to KC-5 | an agent's token carries exactly the capability it asked for and was granted, signed by the realm key and tied to the agent's own key; no grant, no capability; wrong secret, or no proof of a key, no token |
| S3-1 to S3-4 | logs go to a compliance-locked bucket that neither the log writer nor root can delete from, and the agent identity cannot write to it at all |
| OT-1 to OT-5 | a span sent through the OpenTelemetry collector reaches Yukti, which judges it against the agent's registered envelope; identity comes from the credential, not the span |
| S3-5 | the read-only log reader can read logs, their retention and the bucket's lock setting, and cannot write or delete |
| UNIT-1 | gateway unit tests: the instruction file shared by workers (including a real second process), instruction expiry and lift, the log key layout, log-object rules, shared counters, connection reuse, egress address rules, TLS context reuse, the queue of copies for Yukti, the data flow check, forged, expired and never-ending tokens, a replaced signing key, tokens tied to a key in the hands of a thief, an agent that was switched off, bad and revoked certificates, one agent's share |
| UNIT-2 | what counts as guessing at logins, and that a watch which cannot look says so |
| ID-1 to ID-8 | attacks on identity: 200 guesses at an agent's secret, guessed passwords, a signing key taken out of the realm, a stolen token without the agent's key and with a proof that was overheard, one agent flooding the gateway while another works, the admin locked out by guessing, an agent that is switched off |
| CERT-1 | a server whose certificate its CA has taken back gets no request |
| POOL-1 | a killed gateway worker is restarted and the pool is whole again |
| CONTRACT-1 | Anumati's gateway contract matches the pinned hash, and its action_id vectors reproduce with an independent implementation (PENDING if the Anumati checkout is absent) |
| NET-1 | the stand-in for the outside world cannot reach the control plane; the gateway can |
| GW-00 to GW-14 | the agreed gateway vectors (`gateway/test-vectors.json`); GW-02 and GW-03 run with the gateway's data flow check off, to see that Yukti alone finds a call that should not have left and blocks the next; GW-09 to GW-14 are payments judged by Anumati |
| PAY-1 to PAY-8 | payments by an agent through the gateway and Anumati to a simulated venue: 200 at once stop exactly at the limit, one payment sent 32 times at once is paid once, a venue that pays and gives no answer or a late one is not paid again, a revoked grant pays for nothing 2 s later, and nothing is paid while Anumati is paused or its revocation service is silent |
| PAY-LOAD, PAY-AUDIT | 16 agents pay for 40 s while the decider in charge is killed twice, and a keeper, a notary and a gateway worker once; then every order in the venue's own list is matched to its own proven receipt, the grants' caps and the gateway's log |
| PAY-LIFE | every bill is paid in full and once by the bank's own list |
| PROT-1 to PROT-21 | payments with the protections on ([docs/protected-payments.md](docs/protected-payments.md)): each service has its own key; one bill leads to one payment whatever the agent tries; a stolen token without its key pays nothing; a killed decider is replaced by the other; nothing is paid with two of three keepers lost; three notaries saw every decision, and a history that an operator changed is found; an order the user did not ask for does not leave; a supplier's new account is paid only after a call to the number on record; a permission that a person was talked into signing pays nothing; a bookkeeper's login has limits; a payment made with the bank's own key is named to a person within 15 s; one supplier can be stopped without the others; planted cases test the rules every day |
| LEAK-1 to LEAK-8 | customer data does not get out: an agent that read a customer record is stopped on its very next send, even to its own partner host, and so is a second agent that got the data through a shared draft. The receiver's own list says nothing arrived. It holds at every gateway worker, while Yukti does not answer, after both are killed, and for a gateway that lost its disk. Honest work passes, and a person can grant the data class |
| GW-X1 to GW-X25 | further gateway checks: bad tokens, unknown tools, bad arguments, egress into the control plane or cloud metadata, keep-alive and its latency, malformed requests, idle and excess connections, concurrency limit, Yukti down without a call waiting for it (GW-X17) and every copy judged once when it is back (GW-X25), an instruction reaching every worker, log-object rules, an instruction ending at its expiry (GW-X21) and when lifted (GW-X22), a block holding for every spelling of a host (GW-X23), malformed addresses answered and logged (GW-X24) |
| YK-1, YK-2 | Yukti's own blocks end: an operator lifts a live block through Yukti's `POST /v1/enforcement/lifts` and the gateway forwards the next call (YK-1); Yukti restarted with 60 s blocks restores its envelopes, its block holds at every worker until `expires_at` and not after, and the block settles as expired (YK-2). The runner holds Yukti's operator credential, standing in for a human |
| FAULT-1 | a faulty worker forwards a call on Yukti's live block and sends no copy; Yukti finds it by listing the gateway's log and records one bypass (Yukti ADR-0002 stage 4e). Injected with the log-writer identity, the only credential the runner holds |

Load benchmark (separate, not part of the smoke run):

```sh
docker compose --profile bench run --rm -T --no-deps bench 2000 16 4   # calls, connections, client processes
python3 scripts/bench_scale.py 1,2,4 6000 32 4                          # pool sizes, with every container's CPU
```

The smoke run uses a pool of 2 workers; set `GATEWAY_PROCESSES` to change it.

To see that these checks would notice a missing protection, `python3 scripts/protections_off.py`
switches off one at a time on a stack that the smoke run has started, and exactly the expected checks
have to fail each time. It replaces the running Anumati services and removes its own when it is done; run the smoke
script again to have them back.

If your `.env` is older than 1 January 2027, run `sh scripts/gen-env.sh` once. It adds the new
secrets and changes none that are there.
Then `docker compose up -d --wait` starts the new version on the data that is there. Copy the volumes
first if you may want to go back.

CONTRACT-1 reads Anumati's contract from a checkout of Anumati next to this one
(`../anumati`). Without it that check is PENDING, which never counts as a pass. The Anumati
services themselves are built from its public repository at the commit in `compose.yaml`;
set `ANUMATI_CONTEXT` to build a local checkout instead.

`sh scripts/leaks_off.sh` does the same for the leak checks: with the gateway's data flow check
off, every one that expects a leak to be stopped has to fail.

The tests in [prodlab/](prodlab/README.md) run several copies of Yukti and the gateway.

Licensed under Apache-2.0 ([LICENSE](LICENSE)). Components keep their own licenses.

Components and pinned versions: [VERSIONS.md](VERSIONS.md). What this is not:
[LIMITS.md](LIMITS.md). Design: [DESIGN.md](DESIGN.md). Gateway interface:
[docs/gateway-interface.md](docs/gateway-interface.md).
