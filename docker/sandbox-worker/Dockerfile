# TrustFabric Nexus — Hardened Non-Root AI Tool Sandbox Worker
# Multi-stage build with minimal attack surface, UID 65532 (non-root), read-only filesystem compatible.

FROM node:22-alpine AS base
WORKDIR /app

# Create unprivileged user/group 65532 (distroless-compatible nonroot UID/GID)
RUN addgroup -g 65532 -S sandbox && adduser -u 65532 -S sandbox -G sandbox

# Copy strictly the minimal sandbox execution entry script — zero control-plane secrets or credentials
COPY --chown=65532:65532 worker-entry.mjs /app/worker-entry.mjs

# Remove unnecessary package managers and shell tooling to reduce post-compromise utility
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /opt/yarn* /tmp/* \
  && chmod 0555 /app /app/worker-entry.mjs

USER 65532:65532
ENV NODE_ENV=production
ENV TRUSTFABRIC_SANDBOX_EXECUTION=true

ENTRYPOINT ["node", "/app/worker-entry.mjs"]
