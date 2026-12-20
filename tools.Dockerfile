# Tools image for setup and smoke tests: Python (stdlib only) plus the MinIO client,
# copied from the pinned Chainguard image (which has no shell of its own).
ARG PYTHON_IMAGE
ARG MC_IMAGE
FROM ${MC_IMAGE} AS mc
FROM ${PYTHON_IMAGE}
COPY --from=mc /usr/bin/mc /usr/local/bin/mc
WORKDIR /work
