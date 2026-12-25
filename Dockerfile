# syntax=docker/dockerfile:1

# Syft lists the host's packages. Pinned by digest (ADR 0027); Dependabot proposes updates.
FROM anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft

# The agent has no runtime dependencies: Node runs the TypeScript sources directly.
FROM ghcr.io/openasy/base:0.1.0
COPY --from=syft /syft /usr/local/bin/syft
COPY package.json ./
COPY agent ./agent
ENV PORT=9100 HOST_ROOT=/host TMPDIR=/tmp
EXPOSE 9100
# Unprivileged, no capabilities: package databases are world-readable on the host's root, mounted read-only at /host.
CMD ["agent/main.ts"]
