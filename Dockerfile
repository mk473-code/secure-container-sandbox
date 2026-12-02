# Secure Container Sandbox - explicit execution modes.
#
# sandbox:    restricted Kubernetes workload, Phase 1 APIs only, no Phase 2
#             authentication, no R2 credentials or host management packages.
# management: trusted host-side management image with the complete Phase 2
#             backend and website. Runtime credentials/state are never copied
#             into either image; mount them at runtime on the trusted host.
#
# Runtime: supported Alpine Linux 3.24 with Python 3.11. Alpine's apk security
# updates are applied at build time; all Python dependencies remain pinned in
# requirements.txt. No kubectl binary is shipped: host-side monitoring and
# automated response use the trusted host's kubectl, while the optional
# in-cluster /api/sandbox diagnostic uses the mounted read-only ServiceAccount
# through the Kubernetes API (existing RBAC, no new permissions).
#
# Both targets run as non-root UID 100 / GID 101 (matches the K8s Pod spec).

FROM python:3.11-alpine@sha256:7fbad8e4652eae0186429a6f26cf5b23e27e8c6fd7ac4d0cfd7a6988cdeea1e1 AS base

WORKDIR /app

# Apply current Alpine security updates at build time (no extra packages).
RUN apk update && apk upgrade --no-cache

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY security/ ./security/
COPY monitoring/ ./monitoring/
COPY supply_chain/ ./supply_chain/
COPY audit/ ./audit/
COPY ai/ ./ai/
COPY scripts/ ./scripts/
COPY k8s/ ./k8s/
COPY website/ /website/

RUN addgroup -S appuser && adduser -S -G appuser appuser

# ---------------------------------------------------------------------------
# Restricted sandbox workload image
# ---------------------------------------------------------------------------
FROM base AS sandbox

ENV SCS_PHASE2_MODE=sandbox
RUN python scripts/validate_startup.py --sandbox \
    && chown -R appuser:appuser /app /website

USER appuser
EXPOSE 5000
CMD ["python", "app/app.py"]

# ---------------------------------------------------------------------------
# Trusted host-side management image
# ---------------------------------------------------------------------------
FROM base AS management

ENV SCS_PHASE2_MODE=full
COPY r2_archive/ ./r2_archive/
COPY phase2/ ./phase2/
COPY website-phase2/ /website-phase2/

RUN python scripts/validate_startup.py --require-phase2 \
    && chown -R appuser:appuser /app /website /website-phase2

USER appuser
EXPOSE 5000
CMD ["python", "app/app.py"]
