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
ARG CACHE_BUST=2026-12-10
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

# Match K8s/Compose runtime identity explicitly (100:101).
# Fail closed on incompatible existing UID/GID assignments; reuse only safe matching IDs.
RUN set -eu; \
    gid=101; uid=100; \
    existing_group="$(awk -F: -v g="$gid" '$3==g {print $1; exit}' /etc/group || true)"; \
    if [ -n "$existing_group" ]; then \
      app_group="$existing_group"; \
      case "$app_group" in root|wheel) echo "refusing privileged gid $gid group=$app_group" >&2; exit 1 ;; esac; \
    else \
      addgroup -S -g "$gid" appgroup; \
      app_group="appgroup"; \
    fi; \
    existing_user="$(awk -F: -v u="$uid" '$3==u {print $1; exit}' /etc/passwd || true)"; \
    if [ -n "$existing_user" ]; then \
      existing_user_gid="$(awk -F: -v u="$uid" '$3==u {print $4; exit}' /etc/passwd || true)"; \
      [ "$existing_user_gid" = "$gid" ] || { echo "UID $uid exists with incompatible GID $existing_user_gid (expected $gid)" >&2; exit 1; }; \
      case "$existing_user" in root) echo "refusing privileged uid $uid user=$existing_user" >&2; exit 1 ;; esac; \
      app_user="$existing_user"; \
    else \
      adduser -S -D -H -u "$uid" -G "$app_group" appuser; \
      app_user="appuser"; \
    fi; \
    echo "scs-runtime-identity user=$app_user uid=$uid group=$app_group gid=$gid"

# ---------------------------------------------------------------------------
# Restricted sandbox workload image
# ---------------------------------------------------------------------------
FROM base AS sandbox

ENV SCS_PHASE2_MODE=sandbox
RUN python scripts/validate_startup.py --sandbox \
    && chown -R 100:101 /app /website

USER 100:101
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
    && chown -R 100:101 /app /website /website-phase2

USER 100:101
EXPOSE 5000
CMD ["python", "app/app.py"]
