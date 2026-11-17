# ---- Phase 2 / Module 1: Containerization ----
# Clean, minimal, non-root Python/Flask container image.
# Security scanners, Kubernetes orchestration, runtime monitoring, and
# AI layers are added in later phases (Modules 2-5).

FROM python:3.11-slim

# Set the working directory inside the container
WORKDIR /app

# Copy the dependency manifest first to leverage the Docker layer cache
COPY requirements.txt ./

# Install Python dependencies without caching wheels
RUN pip install --no-cache-dir -r requirements.txt

# Copy the application source code plus the security package it imports
# (app.api imports security.gate for the Module 2 vulnerability scan API).
COPY app/ ./app/
COPY phase2/ ./phase2/
COPY policies/ ./policies/
COPY security/ ./security/
# Copy monitoring data (alerts, incidents, analysis logs) and supporting
# modules needed by the read-only dashboard API and Module status checks.
COPY monitoring/ ./monitoring/
COPY ai/ ./ai/
COPY scripts/ ./scripts/
COPY k8s/ ./k8s/
COPY website/ /website/
# Copy Dockerfile into the image so the Module 1 presence check works.
COPY Dockerfile /app/Dockerfile

# Install kubectl for read-only cluster introspection inside the pod
# (Module 3 sandbox status: get deployment, list pods, check namespace).
ADD https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl /usr/local/bin/kubectl
RUN chmod 755 /usr/local/bin/kubectl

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
