# Thin customer-ops sidecar image (check-only HTTP gate).
# Build from repo root:
#   docker build -t governed-sidecar:0.6.0 .
# Run (mount artifacts for key/db persistence):
#   docker run --rm -p 8080:8080 \
#     -e GOVERNANCE_REQUIRE_PERSISTED_KEY=1 \
#     -e GOVERNANCE_API_KEY=... \
#     -v "$PWD/artifacts/customer:/app/artifacts/customer" \
#     governed-sidecar:0.6.0
#
# Tests do not require Docker; this is an optional deploy shape.

FROM python:3.12-slim AS base

WORKDIR /app

# Runtime deps only (no cloud KMS SDK).
COPY requirements.txt pyproject.toml README.md ./
COPY src ./src
COPY certified_governance_unified.py ./
COPY hais ./hais
COPY haven2 ./haven2
COPY imprint ./imprint
COPY scripts/run_sidecar.py ./scripts/run_sidecar.py

RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir -e . \
    && mkdir -p /app/artifacts/customer

# deploy/no-creds/: socket dir (sidecar uid 10001, group 10010 shared with
# the agent); sealed-draft spool (written by the sidecar, read by the relay,
# group 10011 is NOT given to the agent); gate audit dir (sidecar writes,
# relay/anchor-publisher read via group 10012); relay's own audit dir.
# Named volumes mounted here start with this ownership. Default CMD is
# unchanged (root, TCP) for the single-container shape above.
RUN mkdir -p /run/governance /outbox /var/lib/relay \
    && chown 10001:10010 /run/governance \
    && chmod 2770 /run/governance \
    && chown 10001:10012 /app/artifacts/customer \
    && chmod 2750 /app/artifacts/customer \
    && chown 10001:10011 /outbox \
    && chmod 2770 /outbox \
    && chown 10003:10003 /var/lib/relay \
    && chmod 0700 /var/lib/relay

ENV PYTHONUNBUFFERED=1

# deploy/no-creds/ agent image: the base with NO governance env (no key path
# baked in; the agent's credential tripwire flags such names).
FROM base AS agent

# Default final stage: the sidecar (single-container shape above).
FROM base AS sidecar
ENV GOVERNANCE_HOST=0.0.0.0 \
    GOVERNANCE_PORT=8080 \
    GOVERNANCE_DB_PATH=/app/artifacts/customer/audit.db \
    GOVERNANCE_SIGNING_KEY_PATH=/app/artifacts/customer/signing_key.pem

EXPOSE 8080

CMD ["python", "scripts/run_sidecar.py"]
