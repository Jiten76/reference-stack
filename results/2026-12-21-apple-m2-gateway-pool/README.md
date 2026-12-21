# Gateway pool benchmark, 2026-12-21 (Apple M2, Docker Desktop, 8 CPUs, 8 GB)

`scripts/bench_scale.py 1,2,4 6000 32 4`: 6,000 calls per workload, 32 keep-alive
connections, 4 client processes, at pool sizes 1, 2 and 4. Each result carries the
`docker stats` CPU and memory of every container while that workload ran. Every run
kept every integrity check: every call answered with the expected outcome, request ids
unique, upstream arrivals equal forwarded calls, and each call's log object in the
compliance-locked bucket. All runs are kept, the bad ones too.

| Run | Code | Forwarded calls/s (1, 2, 4 processes) | Blocked calls/s (1, 2, 4) |
|---|---|---|---|
| run1-with-nagle-stall | v0.2.2 before TCP_NODELAY (every kept-alive answer waited about 40 ms) | 294, 332, 319 | 430, 465, 475 |
| run2 | TCP_NODELAY on | 404, 379, 248 | 417, 462, 377 |
| run3-final-code | as committed (bench checks each call's own log object) | 295, 356, 260 | 393, 274, 623 |
| diag-yukti-paused | TCP_NODELAY on, Yukti paused so span copies are skipped | 361, -, 536 | 497, -, 619 |

For comparison, v0.2.1 (one process, a new connection per call, 2,000 calls, 16
connections): 169 and 188 forwarded, 216 and 244 blocked
(`results/2026-12-21-apple-m2-gateway-bench-run{1,2}.json`).

What the numbers support:
- Reusing connections and removing the delayed-acknowledgement stall raised one process
  from about 170-190 to about 295-404 forwarded calls per second.
- With Yukti in the path, more processes do not raise throughput: Yukti 0.6.5 runs at
  about one full CPU, and every gateway call waits for its span copy. With Yukti paused,
  four processes reached 536 forwarded calls per second against 361 for one.
  Later the same day: these runs used the stack's own Yukti ledger, which reached 455 MB.
  On a fresh ledger 0.6.5 kept up at 748 forwarded/s, so the cap measured here was 0.6.5
  on a large ledger, not a fixed cost per call. See `../2026-12-21-apple-m2-yukti-ledger-size/`.
- The next shared limit is MinIO (one locked object per call), at 1 to 2 CPUs.
- Run-to-run spread is wide (as much as 274 to 462 for the same configuration). A kind
  Kubernetes cluster also ran in Docker Desktop and used 0.3 to 2 CPUs during the runs.
  These are lab figures for this machine with that noise, not capacity claims.

`diag-yukti-paused-with-nagle-stall-summary.json` is the first Yukti-paused run, made
while the stall still capped every call; it showed no gain and misled the first
diagnosis. Kept for the record.
