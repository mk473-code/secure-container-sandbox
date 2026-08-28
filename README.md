# Secure Container Sandbox

A four-member academic project that builds a hardened, container-based
sandbox for running untrusted workloads. The project progressively adds
image vulnerability scanning, Kubernetes runtime isolation, runtime
activity monitoring, and AI-assisted automated response and
recommendations.

> ⚠️ **Phase 3 / Module 2 — Vulnerability Shield (in progress).** The Flask
> application is Dockerized and now scanned with Trivy for HIGH/CRITICAL
> vulnerabilities before deployment. Modules 3–5 are not yet implemented.

---

## Modules

| # | Module | Description | Status |
|---|--------|-------------|--------|
| 1 | **Containerization** | Dockerize the Flask application and publish a clean base image. | Complete |
| 2 | **Vulnerability Shield** | Scan images with Trivy and gate unsafe images from deployment. | In Progress |
| 3 | **Secure Sandbox** | Deploy through Kubernetes with restricted permissions and resource limits. | Planned |
| 4 | **Runtime Protection** | Monitor running containers and detect suspicious activity. | Planned |
| 5 | **Automated Response** | Stop/isolate the affected container and deploy a clean replacement. | Planned |

## Planned Technologies

Python • Flask • Docker • Trivy • Kubernetes • Linux • Bash • Git • GitHub • Cloud Container Registry • Runtime security tooling • AI-assisted security analysis • AWS/Cloud services

## Project Status

- **Current phase:** Phase 3 / Module 2 — Vulnerability Shield
- **Target completion:** November 3/4, 2026
- See [`PROJECT_PLAN.md`](./PROJECT_PLAN.md) for the full development plan.

## Repository Layout

```
app/                 # Application source code (Flask)
tests/               # Unit and integration tests
scripts/             # Build, setup, and automation scripts
security/            # Vulnerability reports and security policies
monitoring/          # Runtime monitoring and alerting configuration
k8s/                 # Kubernetes manifests (added in Module 3)
docs/                # Architecture, reports, and presentation materials
  docs/architecture/
  docs/reports/
  docs/ppt/
```

## Quick Start (Development)

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
# .venv\Scripts\activate          # Windows

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the application locally
python app/app.py
# Then visit http://127.0.0.1:5000
```

## Vulnerability Scanning (Module 2)

The project uses **Trivy** (official `aquasec/trivy` container image) to scan
Docker images for vulnerabilities. This module implements a **security gate**
that blocks deployment when HIGH or CRITICAL vulnerabilities are detected.

### Security Policy

| Severity | Action |
|----------|--------|
| CRITICAL | **Block** — deployment prevented |
| HIGH     | **Block** — deployment prevented |
| MEDIUM   | Allowed (flagged for awareness) |
| LOW      | Allowed |
| UNKNOWN  | Allowed |

### Running the Security Scan

```bash
# Build the image (if not already built)
docker build -t secure-container-sandbox:v1 .

# Run the security gate (Linux / Git Bash)
./scripts/scan-image.sh

# Or run directly with Python
python security/gate.py --image secure-container-sandbox:v1
```

On Windows PowerShell:

```powershell
.\scripts\scan-image.ps1
```

### Interpreting Results

- **Exit code 0 (PASS):** No HIGH or CRITICAL vulnerabilities found. The
  image may proceed to deployment.
- **Exit code 1 (FAIL):** HIGH or CRITICAL vulnerabilities were detected.
  Deployment is blocked. The detailed JSON report is saved to
  `security/reports/vulnerability-report.json`.

### Running Security Gate Tests

```bash
PYTHONPATH=. python -m unittest discover -s tests -v
```

The tests include:
- **Unit tests** (synthetic Trivy reports) verifying the pass/block logic
  for HIGH, CRITICAL, LOW, MEDIUM, and mixed severities.
- **Integration tests** (real Trivy scan) verifying the actual image scan
  produces a valid report and the gate enforces the policy.

## Docker

### Build the image

```bash
docker build -t secure-container-sandbox:v1 .
```

### Run the container

```bash
docker run -d --name secure-container-sandbox -p 5000:5000 secure-container-sandbox:v1
# Then visit http://127.0.0.1:5000
```

The container runs as a dedicated non-root user (`appuser`) for
reduced attack surface.

### Stop and remove the container

```bash
docker rm -f secure-container-sandbox
```

## Running Tests

Tests use Python's standard-library `unittest` (no extra dependencies):

```bash
PYTHONPATH=. python -m unittest discover -s tests -v
```

Or run a single test module:

```bash
PYTHONPATH=. python -m unittest tests.test_app -v
```

## License

This project is developed for academic purposes as part of a Final Year
Project. See [`PROJECT_PLAN.md`](./PROJECT_PLAN.md) for details.
