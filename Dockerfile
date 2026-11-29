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

FROM python:3.12-slim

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
# the agent) and sealed-mail outbox (group 10011 shared by agent + relay).
# Named volumes mounted here start with this ownership. Default CMD is
# unchanged (root, TCP) for the single-container shape above.
RUN mkdir -p /run/governance /outbox \
    && chown 10001:10010 /run/governance /app/artifacts/customer \
    && chmod 2770 /run/governance \
    && chown 10003:10011 /outbox \
    && chmod 2770 /outbox

ENV GOVERNANCE_HOST=0.0.0.0 \
    GOVERNANCE_PORT=8080 \
    GOVERNANCE_DB_PATH=/app/artifacts/customer/audit.db \
    GOVERNANCE_SIGNING_KEY_PATH=/app/artifacts/customer/signing_key.pem \
    PYTHONUNBUFFERED=1

EXPOSE 8080

CMD ["python", "scripts/run_sidecar.py"]
