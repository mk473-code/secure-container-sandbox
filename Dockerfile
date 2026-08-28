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

# Copy the application source code
COPY app/ ./app/

# Create a dedicated non-root user and transfer ownership of the
# application directory so the container does not run as root.
RUN addgroup --system appuser \
    && adduser --system --ingroup appuser appuser \
    && chown -R appuser:appuser /app

# Drop privileges: run as the non-root user
USER appuser

# Expose the port the Flask application listens on
EXPOSE 5000

# Start the Flask application
CMD ["python", "app/app.py"]
