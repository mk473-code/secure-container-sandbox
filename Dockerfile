# ---- Phase 2 / Module 1: Containerization ----
# Clean, minimal, non-root Python/Flask container image.
# Later modules (scanning, orchestration, monitoring, response, AI) run
# from the packages copied below; enforcement stays outside the sandbox.

# Digest-pinned for reproducible builds. This is the multi-arch manifest
# digest of python:3.11-slim as published on 2026-11-08; refresh it
# deliberately when upgrading the base image.
FROM python:3.11-slim@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535

# Set the working directory inside the container
WORKDIR /app

# Copy the dependency manifest first to leverage the Docker layer cache
COPY requirements.txt ./

# Install Python dependencies without caching wheels
RUN pip install --no-cache-dir -r requirements.txt

# Copy the application source code plus every Python package the app
# imports at startup:
#   - security/      Module 2 gate + Layer 3 posture checks
#   - monitoring/    Module 4/5 logs, audit, cases, risk scoring
#   - supply_chain/  Layer 1/2 attestation and SBOM data
#   - ai/            Module 7 advisory analysis
#   - config/        deterministic policy used by the gate
COPY app/ ./app/
COPY security/ ./security/
COPY monitoring/ ./monitoring/
COPY supply_chain/ ./supply_chain/
COPY ai/ ./ai/
COPY config/ ./config/
COPY scripts/ ./scripts/
COPY k8s/ ./k8s/
COPY website/ /website/
# Copy Dockerfile into the image so the Module 1 presence check works.
COPY Dockerfile /app/Dockerfile

# Install kubectl for read-only cluster introspection inside the pod
# (Module 3 sandbox status: get deployment, list pods, check namespace).
# --checksum verifies the download against the published release digest,
# so a tampered binary cannot enter the image.
ARG KUBECTL_VERSION=v1.35.0
ADD --checksum=sha256:a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989 \
    https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl \
    /usr/local/bin/kubectl
RUN chmod 755 /usr/local/bin/kubectl

# Build-time smoke check: fail the build if any runtime import is missing
# (this is what caught the previously missing supply_chain/ package).
RUN python -c "import app.app"

# Create a dedicated non-root user and transfer ownership of the
# application directory so the container does not run as root.
RUN addgroup --system appuser \
    && adduser --system --ingroup appuser appuser \
            && chown -R appuser:appuser /app /website

# Drop privileges: run as the non-root user
USER appuser

# Expose the port the Flask application listens on
EXPOSE 5000

# Start the Flask application
CMD ["python", "app/app.py"]
