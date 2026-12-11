# Secure Container Sandbox

A four-member academic project that builds a hardened, container-based
sandbox for running untrusted workloads. The project progressively adds
image vulnerability scanning, Kubernetes runtime isolation, runtime
activity monitoring, and AI-assisted automated response and
recommendations.

> ✅ **Phase 2 complete - all 8 security layers implemented and integrated.**
> The hardened sandbox, vulnerability gate, Kubernetes controls, runtime
> detection, response, local evidence retention, and advisory AI analysis are complete.
> See the platform architecture table below for the current layer status.

---

## Modules

| # | Module | Description | Status |
|---|--------|-------------|--------|
| 1 | **Containerization** | Dockerize the Flask application and publish a clean base image. | Complete |
| 2 | **Vulnerability Shield** | Scan images with Trivy and gate unsafe images from deployment. | Complete |
| 3 | **Secure Sandbox** | Deploy through Kubernetes with restricted permissions and resource limits. | Complete |
| 4 | **Runtime Protection** | Monitor running containers and detect suspicious activity. | Complete |
| 5 | **Automated Response** | Stop/isolate the affected container and deploy a clean replacement. | Complete |
| 6 | **Local Evidence Archive** | Local retention of alerts, incidents, AI analysis and reports on the host filesystem, with an optional local-first mirror to a private Cloudflare R2 bucket. | Complete |
| 7 | **AI-Assisted Security Analysis** | Advisory-only analysis, incident summaries, root-cause investigation, and recommendations. | Complete |

## Planned Technologies

Python • Flask • Docker • Trivy • Syft • Grype • Gitleaks • Cosign • Kubernetes • Linux • Bash • Git • GitHub • Runtime security tooling • AI-assisted security analysis (local model, advisory-only) • Local-first evidence retention with an optional private Cloudflare R2 mirror (no AWS)

## Project Status

- **Current phase:** **Stage 12 — Final Release (v2.0.0) prepared.**
- **Accepted deployment:** native Docker/WSL Phase 2 stack (`scs-phase2-sandbox` RC4, `scs-phase2-sandbox-proxy`, `scs-phase2-management` RC15 `secure-container-sandbox:phase2-management-rc15-task10f`, Tracee sensor) with RBAC-authenticated dashboard/API, guarded automated recovery, R2 sync, and Windows-login automatic startup.
- **Verified acceptance (reused evidence):** Stage 11 startup acceptance PASS (boot `2026-12-10 18:56:25 UTC`); Stage 10/Task 10-G final automated recovery PASS (48.99s, 13/13 steps, tx `recovery-811da846a4588405cdea11b907f394ba-ca8e0e20809acb9d98e5bc2ed069077b5bef1e71b91114f61357de7a64c7bf12`, state `recovered`).
- **Safety posture:** destructive response authorization remains disabled (`SCS_ALLOW_DESTRUCTIVE_RESPONSE=false`); no commit/push/tag/publish performed.
- See [`PROJECT_PLAN.md`](./PROJECT_PLAN.md), [`docs/reports/v2.0.0-release-notes.md`](./docs/reports/v2.0.0-release-notes.md), and [`docs/PHASE2_DEPLOYMENT_INSTRUCTIONS.md`](./docs/PHASE2_DEPLOYMENT_INSTRUCTIONS.md).

## Stable Local URLs and Desktop Shortcuts

| Surface | Stable URL | Notes |
|---|---|---|
| Phase 1 Dashboard | `http://127.0.0.1:5001/dashboard` | Existing design preserved |
| Phase 2 SOC | `http://127.0.0.1:5001/phase2` | Existing dark SOC design preserved |
| User login | `http://127.0.0.1:5001/login` | Real auth, no bypass |
| Admin login | `http://127.0.0.1:5001/admin/login` | MFA/RBAC enforced |
| Health | `http://127.0.0.1:5001/health` | Local management backend |

Desktop shortcuts created for the current user:
- `Secure Container Sandbox - Dashboard.url` -> `http://127.0.0.1:5001/dashboard`
- `Secure Container Sandbox - SOC.url` -> `http://127.0.0.1:5001/phase2`

## Automatic Startup and Recovery (Windows / WSL / Docker)

**Authoritative startup mechanism (accepted):** systemd `scs-phase2-startup.service` (enabled) inside WSL (`Ubuntu-24.04`, systemd enabled). A Windows Startup-folder launcher (`C:\ProgramData\scs-phase2\Start-SCSPhase2.ps1` / user Startup cmd) keeps WSL alive (persistent anchor) but does not start the stack.

**Startup sequence (bounded, dependency-aware):** load protected env (`/etc/scs-phase2/startup.env`) -> create runtime dirs -> lock -> docker compose `--no-start` -> **apply nft firewall before sandbox** -> start sandbox -> proxy -> management (health-gated) -> ensure Tracee scoped to current sandbox ID -> publish status snapshot -> enable/start monitoring/status timers; R2 timer enabled when config exists; response producer/dispatcher remain disabled.

### Emergency stop / restart commands

```bash
# WSL (root) - stop/start authoritative service
sudo systemctl stop scs-phase2-startup.service
sudo systemctl start scs-phase2-startup.service
sudo systemctl status scs-phase2-startup.service --no-pager

# Manual start (same script used by systemd)
/usr/local/lib/scs-phase2/scs-phase2-start.sh

# Stop stack (does not delete evidence/data)
/usr/local/lib/scs-phase2/scs-phase2-stop.sh
```

### Limitations (honest)

- **Destructive response disabled by default:** `SCS_ALLOW_DESTRUCTIVE_RESPONSE=false`; producer/dispatcher timers disabled; one controlled recovery acceptance passed (48.99s, 13/13 steps) but destructive mode remains operator-authorized only.
- **R2 sync depends on operator-managed credentials/config** (`/etc/scs-phase2/r2.env`) and outbound connectivity.
- **WSL keepalive uses Startup-folder launcher** (non-admin). `.wslconfig` `vmIdleTimeout` was not changed (would require WSL restart).
- **Full pytest suite** is environment-sensitive on this Windows host (collection/run crashed with a pytest internal PosixPath error); focused Stage 10 finalization regression test passed (2 passed).
- **No commit/tag/push performed.**

## Phase 2 SOC website and authentication

The original Phase 1 dashboard remains at `/dashboard` in `website/`. A
separate dark SOC interface is installed in `website-phase2/` and served at
`/phase2`, `/login` and `/admin/login`. It uses only real backend APIs and has
distinct User and Admin portals.

Authentication is SQLite-backed with Argon2id password hashing, registration
approval, server-side RBAC, expiring/revocable sessions, CSRF tokens, login
throttling/lockout, password recovery, TOTP for administrators and recovery
codes. There are no hardcoded credentials. Bootstrap an administrator with:

```bash
python -m phase2.admin_bootstrap
```

See `docs/PHASE2_IMPLEMENTATION_CHECKLIST.md` and the final implementation
report for the current verification status.

## Platform Architecture

The project delivers **8 integrated security layers** (Phase 2):

| Layer | Security domain | Key features |
|-------|-----------------|--------------|
| **1** | Secure Development & Supply Chain | SBOM generation, dependency scanning, secret detection, image signing/verification, digest-based integrity |
| **2** | Container Security | Dockerfile validation, non-root checks, read-only FS, capability validation, privilege-escalation prevention |
| **3** | Kubernetes Security | Namespace isolation, RBAC validation, NetworkPolicies, Pod Security Standards, admission enforcement, security-context auditing |
| **4** | Runtime Threat Detection | Falco monitoring, event normalization, MITRE ATT&CK mapping, stale-event rejection, alert deduplication |
| **5** | Intelligent Incident Response | Alert reception, workload identity verification, risk assessment, workload isolation, replacement/recovery, dry-run mode |
| **6** | Security Intelligence & Investigation | Incident centre, MITRE ATT&CK mapping, tamper-evident audit logs, threat intelligence, risk scoring, security analytics, notifications, disaster recovery |
| **7** | Local Evidence & Retention | Local artifact retention on the host, artifact availability checks, local reports and audit evidence; optional host-side Cloudflare R2 mirror (local-first) |
| **8** | Security Operations Dashboard | Full backend integration, live status, search/filter, incident details, severity indicators, analytics |

The eight layers wrap the original **7-module enforcement path** (Containerization, Vulnerability Shield, Secure Sandbox, Runtime Protection, Automated Response, Local Evidence Archive, AI Analysis).

## Repository Layout

```
app/                 # Application source code (Flask)
tests/               # Unit and integration tests
scripts/             # Build, setup, automation, and sync scripts
security/            # Vulnerability reports and security policies
monitoring/          # Runtime monitoring, response, AI analysis, local artifacts
  monitoring/alerts/ # Falco alert log (generated, gitignored)
  monitoring/incidents/ # Module 5 incident audit log (generated, gitignored)
  monitoring/analysis/  # AI analysis records (generated, gitignored)
k8s/                 # Kubernetes manifests (added in Module 3)
ai/                  # AI-assisted security analysis (advisory-only)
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
docker build -t secure-container-sandbox:v5 .

# Run the security gate (Linux / Git Bash)
./scripts/scan-image.sh

# Or run directly with Python
python security/gate.py --image secure-container-sandbox:v5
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

## Secure Sandbox (Module 3)

The gated image is deployed into a hardened Kubernetes sandbox. All
workloads run in a dedicated namespace with Pod Security Standards
enforced at the `restricted` level.

### Prerequisites

1. **Docker Desktop** with Kubernetes enabled:
   *Settings → Kubernetes → Enable Kubernetes → Apply & Restart*
   (or verify with `docker desktop kubernetes status`).
2. **kubectl** (bundled with Docker Desktop) — verify with
   `kubectl version --client` and `kubectl cluster-info`.
3. The local image `secure-container-sandbox:v5` (Module 1). Docker
   Desktop Kubernetes uses the local Docker image store directly —
   the deployment sets `imagePullPolicy: IfNotPresent`, so **no
   registry push is required**.

### Deploy

```bash
kubectl apply -f k8s/namespace.yaml
# ServiceAccount + read-only RBAC used by /api/sandbox (required by the
# deployment's serviceAccountName).
kubectl apply -f k8s/rbac.yaml
kubectl apply -f k8s/deployment.yaml
kubectl apply -f k8s/service.yaml
# Default-deny ingress/egress allow-list (needs a CNI that enforces
# NetworkPolicy; see k8s/network-policy.yaml).
kubectl apply -f k8s/network-policy.yaml

# Watch the pod come up
kubectl -n secure-container-sandbox get pods -w
```

### Access the application

The Service is a **LoadBalancer**; Docker Desktop's bundled local routing
(desktop-cloud-provider-kind) maps the external IP to the local host:

```bash
curl http://localhost:5000/          # application info
curl http://localhost:5000/health    # {"status":"healthy"}
```

### Security restrictions applied

| Control | Value |
|---------|-------|
| Namespace | `secure-container-sandbox`, Pod Security `enforce: restricted` |
| runAsNonRoot / runAsUser | `true` / `100` (matches image `appuser`) |
| allowPrivilegeEscalation | `false` |
| Linux capabilities | `drop: ["ALL"]` |
| seccompProfile | `RuntimeDefault` |
| readOnlyRootFilesystem | `true` (writable `/tmp` via 16Mi `emptyDir`) |
| privileged / hostNetwork / hostPID | all disabled — never used |
| Docker socket / hostPath | not mounted |
| Resource requests | 100m CPU / 64Mi memory |
| Resource limits | 500m CPU / 256Mi memory |

### Health checks

- **readinessProbe** — `GET /health` on port 5000 (every 10s)
- **livenessProbe** — `GET /health` on port 5000 (every 20s)

### Verify the sandbox

```bash
./scripts/verify-sandbox.sh
```

Runs ~24 checks against the **live cluster** (not just the YAML):
namespace + Pod Security label, deployment availability, running pod,
service, health endpoint, all security-context settings, resource
requests/limits, and both health probes.

**Validation result (Module 3):** ALL CHECKS PASSED. The running
container was also verified inside the pod: the application process
runs as `uid=100(appuser)` — genuinely non-root at runtime.

### Remove the deployment

```bash
kubectl delete -f k8s/service.yaml
kubectl delete -f k8s/deployment.yaml
kubectl delete -f k8s/namespace.yaml
```

## Runtime Protection (Module 4)

The running sandbox is monitored at the syscall level by **Falco**
(official `falcosecurity/falco` Helm chart, modern-eBPF driver) running
as a DaemonSet in a dedicated `monitoring` namespace. A deterministic
Python detector (`monitoring/detector.py`) classifies Falco events and
records alerts — no AI is involved in detection.

### Architecture

```
Sandbox pod (Module 3 controls untouched)
        │ syscalls
        ▼
Falco DaemonSet (monitoring namespace, privileged host access only there)
        │ JSON events on stdout
        ▼
kubectl logs -f  →  monitoring/detector.py
        │ classify (rule, severity, container, tags)
        ▼
monitoring/alerts/alert-log.jsonl  (JSON-lines audit trail)
        ▼ exit codes 0/1/2 → consumed by Module 5 later
```

### Custom sandbox rules (`monitoring/falco-rules/sandbox-rules.yaml`)

| Rule | Priority | Detects |
|------|----------|---------|
| Sandbox Shell Spawned | CRITICAL | any shell (`sh`, `bash`, …) in the sandbox |
| Sandbox Sensitive File Access | CRITICAL | reads of `/etc/shadow`, `/etc/sudoers`, … |
| Sandbox Package Manager Execution | WARNING | `apt`, `apk`, `pip`, … in the sandbox |
| Sandbox Unexpected Binary Execution | WARNING | `nc`, `nmap`, `curl`, `wget`, … in the sandbox |

The rules are scoped to the sandbox image only — other workloads
(including Falco itself and cluster system pods) do not trigger them.

### Installation (one-time)

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm upgrade --install falco falcosecurity/falco -n monitoring \
    -f monitoring/falco-values.yaml
```

Notes:
- The `monitoring` namespace is labeled
  `pod-security.kubernetes.io/enforce=privileged` because Falco's
  kernel-level event collection requires elevated host access. This is
  isolated from the sandbox namespace and does not weaken Module 3.
- Falco chart 4.x nests engine config under the `falco:` key in values
  (`json_output: true` etc. — see `monitoring/falco-values.yaml`).

### Running the detector

```bash
kubectl -n monitoring logs -f -l app.kubernetes.io/name=falco -c falco \
    | python monitoring/detector.py
```

Exit codes (deterministic contract for Module 5):
- `0` — no alerts observed
- `1` — at least one CRITICAL/ERROR alert observed
- `2` — only WARNING-or-lower alerts observed
- `3` — usage error

Alerts are appended to `monitoring/alerts/alert-log.jsonl` (generated
artifact, ignored by Git).

### Demonstrating detection

```bash
./scripts/demo-runtime-detection.sh
```

Starts streaming Falco output, generates real suspicious activity
inside the sandbox pod via `kubectl exec` (shell spawn; `/etc/shadow`
read attempt), runs the detector, and prints the captured alerts.
Validated on the live cluster: **7 CRITICAL alerts captured**.

### Automated tests

17 detector unit tests (synthetic Falco events) verify parsing,
classification, severity ordering, and exit-code behavior:

```bash
PYTHONPATH=. python -m unittest tests.test_detector -v
```

## Automated Response (Module 5)

Consumes Module 4 alerts and executes a deterministic, narrowly-scoped
response policy. Response logic is fully separated from detection
(`monitoring/response.py`).

## Local Evidence Archive (Module 6)

Security artifacts are retained **locally on the host filesystem**. Local
files are authoritative. An **optional, local-first mirror** can copy
allow-listed evidence to a private Cloudflare R2 bucket through the
host-side service; the mirror never deletes, moves, or rewrites local
evidence. It is inert until an operator configures credentials.

There is no AWS account, SDK, IAM, CloudWatch, or AWS CLI in this project.
Cloudflare R2 is reached through its S3-compatible API with the maintained
MinIO Python SDK (`minio==7.2.20`).

> **Live validation verified:** real R2 authentication, synthetic upload,
> listing, download, SHA-256 equality, and duplicate prevention succeeded.
> No project evidence was uploaded. See
> [`docs/R2_ARCHIVE.md`](./docs/R2_ARCHIVE.md).

### What is retained locally

| Artifact | Location | Produced by |
|---|---|---|
| Runtime detection events | `monitoring/alerts/alert-log.jsonl` | Module 4 (Falco detector) |
| Incident audit records | `monitoring/incidents/incident-log.jsonl` | Module 5 (automated response) |
| AI analysis records | `monitoring/analysis/analysis-log.jsonl` | Module 7 (advisory analysis) |
| Advisory reports | `docs/reports/*.md` | Module 7 |
| Tamper-evident audit chain | `monitoring/audit/` | Phase 2 audit module |
| Vulnerability reports | `security/reports/` | Module 2 (Trivy gate) |

Generated artifacts are gitignored. The dashboard reads these files
directly, and the module status endpoint reports local availability.
A missing artifact is reported as unavailable rather than fabricated.

### Optional Cloudflare R2 mirror

When configured, the host scheduler mirrors only the strict evidence
allow-list (`monitoring/alerts`, `monitoring/incidents`,
`monitoring/analysis`, `security/reports`, and opt-in categories) to the
private `secure-container-evidence` bucket. Object keys are
content-addressed (`<prefix>/<category>/<sha256>.<ext>`), so sync is
idempotent. Uploads and downloads are SHA-256 verified, transient failures
retry with capped backoff, and the SQLite ledger survives offline periods.
Git-tracked evidence and credential-shaped files are excluded by default.

```bash
# Secure local credential entry (hidden secret prompt; gitignored file)
./scripts/r2-configure.sh
# powershell -ExecutionPolicy Bypass -File scripts/r2-configure.ps1

python -m r2_archive status --probe
python -m r2_archive sync --mode full
python -m r2_archive smoke        # synthetic, non-sensitive smoke test
./scripts/r2-sync.sh start        # host-side automatic scheduler
```

The dashboard shows the real connection, scheduler, ledger counts,
categories, and offline-fallback state. It never holds a credential and
never claims the Kubernetes pod can reach R2.

Documentation: [`docs/R2_ARCHIVE.md`](./docs/R2_ARCHIVE.md),
[`docs/R2_ARCHITECTURE.md`](./docs/R2_ARCHITECTURE.md),
[`docs/R2_SECURITY.md`](./docs/R2_SECURITY.md),
[`docs/R2_TESTING.md`](./docs/R2_TESTING.md).

### Honest limitations

- Local retention is **not** off-host backup unless the optional mirror is
  configured and a real upload succeeds.
- Deleting the local repository removes the generated evidence unless it
  is copied elsewhere separately.
- R2 credentials are needed only for the optional mirror; Module 6 works
  fully without them.
- **Live R2 connectivity verified** with synthetic content; scheduler left stopped.

### Response policy

| Severity | Action |
|----------|--------|
| CRITICAL / ERROR | **isolate + replace + verify** (scale Deployment to 0, scale back to 1 for a fresh pod from the same gated image, confirm rollout, health, and Module 3 controls) |
| WARNING | log / observe only — never destructive |
| unknown rule | no action |
| out-of-scope workload | no action (recorded as skipped) |

**Hard scoping:** only `deployment/secure-container-sandbox` in namespace
`secure-container-sandbox` can ever be touched. Any other workload is
refused. The policy also requires the alert rule to be a known Module 4
sandbox rule — an arbitrary "CRITICAL" label is not sufficient to trigger
a response.

### DRY-RUN mode

`--dry-run` plans and records every step without executing any cluster
command — safe for testing and demonstration. A CRITICAL dry-run returns
exit code `1` with `result: dry_run_planned`.

### Incident audit log

Each incident is appended to `monitoring/incidents/incident-log.jsonl`
(generated artifact, ignored by Git) and includes:

- timestamp, event rule, event output, severity
- affected namespace/deployment/pod
- response action
- step-by-step result (isolate / replace / rollout / health / security)
- replacement status and verification result

### Demonstrating automated response

```bash
# Safe dry-run (no cluster changes)
./scripts/demo-automated-response.sh --dry-run

# Full live demonstration (replaces the workload)
./scripts/demo-automated-response.sh
```

The demo shows: **NORMAL** (pod running, `/health` healthy) → **ATTACK**
(shell in the sandbox pod) → **DETECTION** (Falco → detector →
CRITICAL) → **RESPONSE** (isolate + replace) → **RECOVERY** (new pod
Ready, `/health` healthy) → **AUDIT** (incident recorded) →
**SECURITY** (Module 3 controls re-verified intact; unrelated workloads
unchanged).

### Automated tests

```bash
PYTHONPATH=. python -m unittest tests.test_response -v
```

15 tests (kubectl mocked, no cluster required) cover CRITICAL response,
WARNING non-destructive behavior, unknown-event handling, workload
scoping, dry-run behavior, replacement verification, and failure handling.

## Docker

### Build the image

```bash
docker build -t secure-container-sandbox:v5 .
```

### Run the container

```bash
docker run -d --name secure-container-sandbox -p 5000:5000 secure-container-sandbox:v5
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

The optional R2 mirror has a dedicated 83-test suite (configuration,
integrity, evidence selection, ledger, upload/download/dedupe/retry/offline,
concurrency, scheduler, API auth, redaction, and frontend checks):

```bash
PYTHONPATH=. python -m unittest \
  tests.test_r2_config tests.test_r2_integrity tests.test_r2_evidence \
  tests.test_r2_ledger tests.test_r2_sync tests.test_r2_security \
  tests.test_r2_api tests.test_r2_scheduler -v
node tests/frontend_check.js
node tests/frontend_offline_check.js
```

See [`docs/R2_TESTING.md`](./docs/R2_TESTING.md) for counts and live
synthetic-validation results.

## Dashboard API & Hardening (Phase 7)

The Flask backend exposes a read-only dashboard API (`app/api.py`, registered on
the `/api` prefix) plus one **authenticated, rate-limited** mutating endpoint.
It is the web-facing surface that the static `website/` showcase polls.

### Endpoints

| Method | Endpoint | Auth | Notes |
|---|---|---|---|
| GET  | `/api/health` | no | service/health/version |
| GET  | `/api/modules` | no | Module 1–7 presence status |
| GET  | `/api/sandbox` | no | cluster read-only inspection; `503` when unreachable |
| GET  | `/api/detections` | no | Falco alert log (`?limit=`, `?severity=`) |
| GET  | `/api/incidents` | no | Module 5 audit log (read-only) |
| GET  | `/api/security/scan` | no | latest Trivy report |
| GET  | `/api/ai/analysis` | no | AI advisory records (read-only) |
| GET  | `/api/ai/reports` | no | advisory reports list |
| GET  | `/api/config` | no | safe constants + capability flags |
| GET  | `/api/r2/status` | no | R2 status, metrics, categories, scheduler heartbeat |
| GET  | `/api/r2/health` | no | live R2 connection probe |
| GET  | `/api/r2/stats` | no | R2 metrics subset |
| GET  | `/api/r2/objects` | **Bearer token** | ledger inventory; `?source=remote` lists R2 |
| GET  | `/api/r2/pending` | **Bearer token** | pending/failed uploads |
| GET  | `/api/r2/download` | **Bearer token** | SHA-256 verified evidence download |
| POST | `/api/security/scan` | **Bearer token** | trigger a validated Trivy scan (host only; `503` in-cluster) |
| POST | `/api/r2/sync` | **Bearer token** | manual `full`/`retry`/`verify` R2 sync |

### Hardening controls

- **Authentication (mutating endpoints).** `POST /api/security/scan` requires
  `Authorization: Bearer <SCS_ADMIN_TOKEN>`.
  Token compares are constant-time (`hmac.compare_digest`). If the token is not
  configured the endpoints fail closed (`503 auth_not_configured`); a missing
  or wrong token returns `401`. Read-only endpoints stay open for the public
  dashboard.
- **Rate limiting.** Fixed-window, keyed by a **hash** of the token when one is
  presented and by client IP otherwise. Returns `429` when exceeded. Bucket
  memory is capped (10 000 entries, oldest evicted) and pruning runs at most
  once per second, so unique-token flooding cannot exhaust memory or CPU.
  The static frontend never holds a token, so browser-triggered writes are not
  possible by design.
- **Exact-origin CORS.** Enabled only via `SCS_CORS_ORIGINS`
  (comma-separated exact origins). Non-listed origins get **no** CORS headers,
  and `Access-Control-Allow-Origin` is never `*`. `OPTIONS` preflight is
  handled for mutating requests (`GET, POST, OPTIONS`). A loopback-origin
  convenience exception exists for the local static preview but is **off by
  default**; enable it only in local development with
  `SCS_CORS_DEV_LOOPBACK=1`.
- **Structured access logging.** Every request is appended as one JSON line to
  `logs/api-access.jsonl` (or `SCS_ACCESS_LOG`). The log records method, path,
  status, duration, and a hashed client identifier — it **never** contains
  Authorization headers, request bodies, or credentials. `auth` is `true` only
  for requests that actually presented a valid token; open reads are logged as
  anonymous.

### Dashboard data source

The detector, responder, and AI analysis run **outside** the cluster (on the
host), so their JSONL artifacts live in `monitoring/`. The hardened pod runs
with a read-only root filesystem and does not mount those paths: an in-cluster
dashboard therefore serves a **snapshot baked at image build time**. For live
detections, incidents, and analysis, run the dashboard on the host
(`python app/app.py`, see Quick Start) or populate the files before building the
image. The deployment comments document this boundary, and the API reports the
scan endpoint as unavailable in-cluster rather than failing with a 500.

### Configuration environment variables

| Variable | Default | Purpose |
|---|---|---|
| `SCS_ADMIN_TOKEN` | *(unset)* | bearer token required for mutating endpoints |
| `SCS_CORS_ORIGINS` | *(unset)* | comma-separated exact origins allowed CORS |
| `SCS_CORS_DEV_LOOPBACK` | `0` | set to `1` to allow any loopback HTTP origin (local preview only) |
| `SCS_RATE_LIMIT_ENABLED` | `1` | set to `0`/`false` to disable rate limiting |
| `SCS_RATE_LIMIT_READS` | `1000` | read requests/minute per client |
| `SCS_RATE_LIMIT_WRITES` | `300` | mutating requests/minute per client |
| `SCS_TRUST_PROXY` | `0` | set to `1` only behind a trusted proxy that sets `X-Forwarded-For` |
| `SCS_ACCESS_LOG` | `logs/api-access.jsonl` | access-log JSONL path |

> **Deployment note.** For any non-local deployment run the app behind an HTTPS
> reverse proxy with a production WSGI server (e.g. `gunicorn`) and set
> `SCS_CORS_ORIGINS` to the deployed website origin. Set `SCS_TRUST_PROXY=1` only when
> that proxy is trusted to supply `X-Forwarded-For`; otherwise every client
> shares the proxy's rate-limit bucket. Never set `SCS_ADMIN_TOKEN` to a value
> committed to the repository, and never ship it inside `website/`.

## License

This project is developed for academic purposes as part of a Final Year
Project. See [`PROJECT_PLAN.md`](./PROJECT_PLAN.md) for details.
