# Versions

Every image is pinned by digest in `compose.yaml`. This table records which tag each digest
was pulled from, and when. Re-pinning means pulling, recording the new digest here, and
rerunning `scripts/smoke.sh`.

| Component | Pulled as (tag) | Digest | Version reported | Pulled |
|---|---|---|---|---|
| Keycloak | quay.io/keycloak/keycloak:26.4 | sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007 | Keycloak 26.4.7 | 2026-12-20 |
| Postgres | postgres:17-alpine | sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 | 17 | 2026-12-20 |
| MinIO server | cgr.dev/chainguard/minio:latest | sha256:d55f7d1f66811a6c43e045dcbda56809e1d7517af3e873db801970799a4a30b1 | RELEASE.2026-12-14T00-10-59Z | 2026-12-20 |
| MinIO client | cgr.dev/chainguard/minio-client:latest | sha256:42e12600bb3c827e81f6d65edd19d1f627f781963c614061b8b00d4453b02a86 | reports DEVELOPMENT.GOGET | 2026-12-20 |
| OpenTelemetry collector | otel/opentelemetry-collector-contrib:0.115.1 | sha256:d2da12c4336a79758826700be9e21ecf4a9f7d945b7f8a58ba55ee3fa45427c8 | 0.115.1 | 2026-12-20 |
| Python (Yukti and tools base) | python:3.13-slim | sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 | 3.13 | 2026-12-20 |
| Yukti | built from github.com/Jiten76/yukti | commit dc49121873358a185ba8e9c5a9e9b6cc354711d7 (signed tag v0.7.1) | 0.7.1 | 2026-12-22 |
| Anumati | built from github.com/Jiten76/anumati | commit 281b3fc276261cc00b854e637c7ecf2541e72045 | unreleased | 2026-12-28 |

Built in this repo, not pulled: the gateway (`refstack-gateway:0.5.0`, from `gateway/`,
interface v0.5) and the recording upstream (`refstack-upstream:local`, from
`gateway/upstream/`), both on the Python base above.

MinIO images: on 2026-12-20 the `minio/minio` and `minio/mc` images on Docker Hub and
quay.io refused anonymous pulls from this machine. The Chainguard builds are compiled
from MinIO's own source and were pullable. The client build carries no release version
string; its digest is the pin.

## Venue adapters (Tier C, disabled, owner-run)

None are wired in step 1. When added, their sandbox endpoints and SDK versions are
recorded here and only here; product docs stay venue-neutral.
