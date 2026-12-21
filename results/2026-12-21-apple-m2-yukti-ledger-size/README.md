# Yukti and ledger size, 2026-12-21 (owner's M2 laptop, Docker Desktop)

Why: the pool benchmark earlier the same day (`../2026-12-21-apple-m2-gateway-pool`) put
the limit at Yukti, about 295 to 404 forwarded calls/s with Yukti at about one CPU. Those
runs used the stack's own Yukti ledger, which by 19:06 held 336,020 records (455 MB).
While profiling Yukti, it could not restart on that ledger under its 512 MiB limit.

What changed between runs: only the Yukti image and its ledger. Same stack, gateway pool
of 2, `scripts/bench_scale.py 2 6000 32 4`, the upstream restarted before each run. Every
run below is valid: all 6,000 calls in each workload answered, forwarded calls equal
upstream arrivals, every call's log object present, and Yukti received every copy (6,000
sent, 0 failed), except where noted.

| Run | Yukti | Ledger | Forwarded/s | Blocked/s |
|---|---|---|---|---|
| 1-fixed-fresh | 0.6.6-dev (Yukti branch, e767038) | fresh | 781 | 876 |
| 2-v065-fresh | 0.6.5 | fresh | 748 | 901 |
| 3-fixed-455MB | 0.6.6-dev | copy of the 455 MB ledger | 750 | 1,021 |
| 4-fixed-fresh-repeat | 0.6.6-dev | fresh | 687 | 798 |
| 5-v065-455MB-2GiB | 0.6.5, memory limit raised to 2 GiB to let it start | copy of the 455 MB ledger | 515, **invalid: Yukti received 0 copies** (64 failed, the rest skipped by the gateway's backoff) | 520 (all copies received) |

Restart on the 455 MB ledger, measured separately: 0.6.5 needed 1.36 GiB and 59 s to
start (killed at 512 MiB); 0.6.6-dev started in 22 s using 58 MiB.

What the numbers support:
- On a fresh ledger Yukti 0.6.5 keeps up with the pool (748 forwarded/s, Yukti under one
  CPU). The earlier "Yukti caps the pool at 295 to 404" was 0.6.5 running on a large
  ledger, not a fixed cost per call.
- With a large ledger, 0.6.5 needs memory in proportion to the ledger to start, answers
  no copies in the first run after starting, then runs slower (520/s here). The fixed
  build is not slowed by the same ledger.
- The fixed build's other change (the ledger file kept open) shows no difference on a
  fresh ledger: runs 1, 2 and 4 are within the run-to-run spread (687 to 781).
- Single runs on one laptop with a kind Kubernetes cluster also running; spread between
  repeats of one configuration is about 10 to 15%. Lab figures, not capacity claims.

Also found and fixed during these runs: the stand-in upstream grew about 38 KB per
forwarded call and was killed at its 128 MiB limit (glibc memory arenas, one per
short-lived connection thread). `MALLOC_ARENA_MAX=2` in `compose.yaml`; it then levels
off at 36 to 47 MiB.
