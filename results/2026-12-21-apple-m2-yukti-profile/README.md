# Yukti 0.6.5 ingest profile, 2026-12-21 (owner's M2 laptop, Docker Desktop)

Why: the gateway pool benchmark (`../2026-12-21-apple-m2-gateway-pool`) showed Yukti at
about one CPU (mean 85 to 98%) while the pool forwarded 260 to 356 calls/s, each call
waiting for its span copy. That is about 2.5 to 2.8 ms of Yukti CPU per span.
Correction, later the same day: those runs used a 455 MB ledger. On a fresh ledger Yukti
0.6.5 kept up at 748 forwarded calls/s under one CPU, so most of that per-span figure was
the large ledger (`../2026-12-21-apple-m2-yukti-ledger-size/`). The running-server
profile of 12,000 calls on a fresh ledger is summarized there in the Yukti changelog
(0.6.6 unreleased): opening and closing the ledger file per record was the largest
single cost under disk load.

How: `prof.py` runs Yukti's real app (`create_app`, dataflow mode, durable chain file)
in the refstack-yukti:0.6.5 image, posts 3,000 copies of the gateway's span through
`/v1/traces` with FastAPI's in-process test client, and profiles them with cProfile.

```
docker compose run --rm -T --no-deps -v "$PWD/results/2026-12-21-apple-m2-yukti-profile:/prof:ro" --entrypoint python yukti /prof/prof.py
```

What it shows (`profile-3000-spans.txt`):
- Yukti's own handler (`ingest_traces`, judging and recording) costs about 0.9 ms of the
  span; `judge_span` about 0.8 ms of that.
- Each span writes 3 ledger records (9,601 lines for 3,200 spans), and each write
  reopens the chain file. Writing costs about 0.6 ms per span, of which secret
  redaction (`redaction.walk`) is about 0.3 ms.
- The rest of the 2.5 to 2.8 ms is outside Yukti's logic: the HTTP server, the
  FastAPI and Starlette middleware stack, and JSON decoding. This profile cannot split
  that part further, because the test client is in the same process; a profile of the
  running server is needed for that.

What it means for scaling: Yukti keeps state that is keyed two ways. Read taint and
sessions are kept per agent principal (taint across requests within a one-hour window);
flows and cross-span taint are kept per run; registered envelopes are needed by every
span that names another agent (delegation checks). No single key splits all of it, so
several Yukti processes would miss detections unless that state is shared.
