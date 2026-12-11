Secure Container Sandbox

A four-member academic project that builds a hardened, container-based sandbox
for running untrusted workloads. The project implements defense-in-depth
security across containerization, vulnerability scanning, Kubernetes isolation,
runtime monitoring, automated response, local evidence retention, and
AI-assisted security analysis.

Project status: **Stage 12 - Final Release (v2.0.0) prepared** (Phase 2 complete; 8 security layers implemented and integrated).
The original 7-module enforcement path (Modules 1-7) is preserved and wrapped by
8 additional security layers. Modules 1-5 form the authoritative enforcement
path, Module 6 provides local evidence retention, and Module 7 provides
advisory-only AI-assisted analysis. The AI layer never makes or overrides
enforcement decisions.

**Accepted native Docker/WSL deployment (v2.0.0):** sandbox (`scs-phase2-sandbox`, RC4 hardened image, internal-only), proxy (`scs-phase2-sandbox-proxy`, 127.0.0.1:5500), management (`scs-phase2-management`, deployed image `secure-container-sandbox:phase2-management-rc15-task10f`, 127.0.0.1:5001, RBAC), Tracee sensor scoped to current sandbox, guarded automated recovery (destructive authorization disabled by default), Cloudflare R2 evidence sync (protected config), and automatic Windows-login startup (WSL keepalive + systemd `scs-phase2-startup.service` authoritative). Existing Trivy evidence: RC4 sandbox + RC15b management (CRITICAL/HIGH gate PASS, no rescan).

**Verified acceptance (reused evidence):** Stage 11 startup PASS (boot 2026-12-10 18:56:25 UTC; firewall before sandbox; mgmt/proxy 200; Tracee scoped; timers active; R2 online/healthy; no restart loop). Stage 10/Task 10-G automated recovery PASS - tx `recovery-811da846a4588405cdea11b907f394ba-ca8e0e20809acb9d98e5bc2ed069077b5bef1e71b91114f61357de7a64c7bf12`, state `recovered`, **48.99s**, **13/13 steps** (isolation/removal, approved-image replacement, health+security controls, Tracee reacquisition, fresh evidence, monitoring restoration, endpoints 200). Destructive auth disabled after.

Phase 2 also delivers the separate SOC website (`website-phase2/`), User/Admin auth with server-side RBAC, twelve security enhancements, bounded evidence generation, and Cloudflare R2 scheduler persistence. No Phase 3 is planned.

Modules

#

Module

Description

Status

1

Containerization

Dockerize the Flask application into a reproducible, non-root image.

Complete

2

Vulnerability Shield

Scan images with Trivy and block images containing HIGH or CRITICAL vulnerabilities.

Complete

3

Secure Sandbox

Deploy the workload on Kubernetes with restricted permissions, resource limits, and hardened container settings.

Complete

4

Runtime Protection

Monitor runtime activity with Falco and deterministically classify suspicious events.

Complete

5

Automated Response

Isolate compromised sandbox workloads, replace them, verify recovery, and record incidents.

Complete

6

Local Evidence Archive

Retain security artifacts locally on the host filesystem: alerts, incidents, AI analysis records, reports, and audit evidence. Optionally mirror the same allow-listed evidence to a private Cloudflare R2 bucket through a host-side service; local files remain authoritative and are never deleted.

Complete

7

AI-Assisted Security Analysis

Analyze incidents and security findings and provide advisory explanations and recommendations without controlling enforcement.

Complete

## Phase 2 — Security Layers (8 integrated layers)

The Phase 2 implementation adds 8 security layers that wrap and extend the original 7-module enforcement path.

| Layer | Domain | Key capabilities |
|-------|--------|-----------------|
| 1 | Secure Development & Supply Chain | SBOM generation, dependency vulnerability scanning, secret scanning, image signing/verification, digest-based image integrity |
| 2 | Container Security | Dockerfile validation, non-root enforcement, read-only filesystem, Linux capability validation, privilege-escalation prevention, resource limits |
| 3 | Kubernetes Security | Namespace isolation, RBAC validation, NetworkPolicies, Pod Security Standards, security-context validation, admission policy, workload auditing |
| 4 | Runtime Threat Detection | Falco monitoring, event normalization, MITRE ATT&CK mapping, alert deduplication, stale-event rejection, fresh-event identification |
| 5 | Intelligent Incident Response | Alert reception, event validation, workload identity verification, risk assessment, policy evaluation, workload isolation, replacement/restore, rollout/health verification, incident recording |
| 6 | Security Intelligence & Investigation | Incident centre, evidence collection, MITRE ATT&CK mapping, tamper-evident audit logs, threat intelligence, risk scoring, security analytics, notifications, disaster recovery |
| 7 | Local Evidence & Retention | Local artifact retention on the host, artifact availability checks, local reports and audit evidence; optional local-first Cloudflare R2 mirror |
| 8 | Security Operations Dashboard | Centralized SOC interface, live backend integration, search/filter, incident details, severity indicators, analytics, notifications, reports |

Architecture diagram (8-layer view):

                    Secure Container Sandbox
                             |
                             v
                +-----------------------------+
                |  Security Operations Dashboard (Layer 8) |
                +-----------------------------+
                             |
                             v
                +-----------------------------+
                |  Security Intelligence & Investigation (Layer 6) |
                |  AI advisory, investigation, analytics, threat intel |
                +-----------------------------+
                             |
                             v
                +-----------------------------+
                |  Intelligent Incident Response (Layer 5) |
                |  detect -> verify -> isolate -> replace -> verify |
                +-----------------------------+
                             |
                             v
                +-----------------------------+
                |  Runtime Threat Detection (Layer 4) |
                |  Falco -> detector -> alerts |
                +-----------------------------+
                             |
                             v
                +-----------------------------+
                |  Kubernetes Security (Layer 3) |
                |  NetworkPolicies, RBAC, PSS, policy-as-code |
                +-----------------------------+
                             |
                             v
                +-----------------------------+
                |  Container Security (Layer 2) |
                |  Dockerfile validation, non-root, read-only FS, capabilities |
                +-----------------------------+
                             |
                             v
                +-----------------------------+
                |  Secure Development & Supply Chain (Layer 1) |
                |  SBOM, dependency scan, secret scan, image signing |
                +-----------------------------+
                             |
                             v
                Original 7-module enforcement path
                (Containerization -> Vulnerability Shield -> Secure Sandbox
                 -> Runtime Protection -> Automated Response -> Local Evidence -> AI)

                    Secure Container Sandbox
                             |
                             v
                    +------------------+
                    | Flask Application|
                    +------------------+
                             |
                             v
                    Module 1: Docker
                             |
                             v
                 Module 2: Trivy Security Gate
                    HIGH / CRITICAL blocked
                             |
                             v
                 Module 3: Kubernetes Sandbox
                 restricted Pod Security
                             |
                             v
                  Module 4: Falco Detection
                             |
                    suspicious event
                             |
                             v
                 Module 5: Automated Response
                  isolate -> replace -> verify
                             |
              +--------------+--------------+
              |                             |
              v                             v
     Module 6: Evidence Archive     Module 7: AI Layer
        local files authoritative     advisory analysis
        optional R2 mirror (host)     read-only only

Enforcement boundary

Modules 1–5 form the security enforcement path (image gate, Kubernetes isolation,
Falco detection, deterministic response).

New Phase 2 layers
- Layer 1 (Supply Chain) validates build-time artifacts before deployment.
- Layer 2 (Container Security) enforces hardening controls at runtime.
- Layer 3 (Kubernetes Security) enforces namespace/network/RBAC/policy boundaries.
- Layer 4 (Runtime Threat Detection) normalizes and classifies Falco events,
  maps them to MITRE ATT&CK, and rejects stale events.
- Layer 5 (Intelligent Incident Response) verifies identity, assesses risk,
  applies policies, isolates workloads, replaces/repairs them, and records incidents.
- Layer 6 (Security Intelligence & Investigation) provides investigation, analytics,
  risk scoring, threat intelligence, notifications, audit logs, and disaster recovery.
- Layer 7 (Local Evidence) retains alerts, incidents, analysis, reports and
  audit records on the host filesystem, with an optional local-first
  Cloudflare R2 mirror run by a host-side scheduler.
- Layer 8 (Security Operations Dashboard) provides the central SOC interface.

AI analysis (Module 7) never makes or overrides enforcement decisions. Local
evidence retention (Layer 7) never affects the security decision path.

Planned Technologies

Languages / Frameworks: Python, Flask, Bash, PowerShell

Containerization: Docker, containerd

Vulnerability Scanning: Trivy, Syft, Grype

Supply Chain: Cosign (optional), Gitleaks (secret detection)

Orchestration: Kubernetes / Docker Desktop Kubernetes

Runtime Security: Falco, modern BPF probe

Security Policies: Kubernetes Pod Security Standards (restricted), policy-as-code

Local Evidence: local filesystem retention under monitoring/ and docs/reports, with an optional host-side Cloudflare R2 mirror

AI: Local Ollama provider with deterministic rule-based fallback

Testing: Python unittest, pytest

Version Control: Git / GitHub

Infrastructure as Code: kubectl / YAML manifests

Repository Layout

app/
  app.py                     # Flask application

ai/
  analysis.py                # AI analysis orchestration
  prompts.py                 # Controlled prompt construction
  provider.py                # Provider abstraction
  schemas.py                 # Analysis schemas / validation
  providers/
    local_ollama.py          # Optional local Ollama provider
    local_rulebased.py       # Deterministic fallback provider

k8s/
  namespace.yaml             # Sandbox namespace + Pod Security
  deployment.yaml            # Hardened sandbox Deployment
  service.yaml               # Sandbox Service

monitoring/
  detector.py                # Deterministic runtime event detector
  response.py                # Deterministic automated response
  falco-values.yaml          # Falco configuration
  falco-rules/
    sandbox-rules.yaml       # Sandbox-specific runtime rules
  alerts/                     # Local alert log (generated)
  incidents/                  # Local incident audit log (generated)
  analysis/                   # Local AI analysis log (generated)

scripts/
  analyze.ps1                # AI analysis entry point
  analyze.sh
  demo-automated-response.sh # Module 5 live demonstration
  demo-runtime-detection.sh  # Module 4 live demonstration
  scan-image.ps1             # Module 2 Windows wrapper
  scan-image.sh              # Module 2 shell wrapper
  verify-sandbox.sh          # Security verification

security/
  gate.py                    # Vulnerability security gate
  reports/                   # Generated scan reports

tests/
  test_ai_analysis.py
  test_app.py
  test_detector.py
  test_response.py
  test_security_gate.py

docs/
  architecture/
  reports/
  ppt/

Dockerfile
PROJECT_PLAN.md
README.md
requirements.txt

Generated logs, local secrets, vulnerability caches, and other generated
artifacts are excluded through .gitignore.

Module 1 — Containerization

The Flask application is packaged as a reproducible Docker image.

Key properties:

Non-root container execution.

Versioned image:
secure-container-sandbox:v5

Minimal application structure.

Docker-based development and deployment foundation.

Automated tests included.

Module 2 — Vulnerability Shield

The project uses Trivy to scan Docker images for known vulnerabilities.

Security policy:

HIGH vulnerabilities block the image.

CRITICAL vulnerabilities block the image.

LOW and MEDIUM vulnerabilities are below the configured deployment
threshold.

Trivy returns a CI/CD-friendly exit code.

Machine-readable vulnerability reports are generated.

The security decision is deterministic and does not depend on AI.

Example:

./scripts/scan-image.sh

On Windows:

.\scripts\scan-image.ps1

The project security gate is implemented in:

security/gate.py

Module 3 — Secure Sandbox

The application is deployed into a dedicated Kubernetes namespace:

secure-container-sandbox

The namespace uses Kubernetes Pod Security Standards with:

enforce = restricted
audit   = restricted
warn    = restricted

The sandbox Deployment uses hardened settings including:

runAsNonRoot: true

fixed non-root UID/GID

seccompProfile: RuntimeDefault

allowPrivilegeEscalation: false

readOnlyRootFilesystem: true

all Linux capabilities dropped

CPU and memory requests/limits

readiness and liveness probes

writable /tmp through emptyDir

no privileged mode

no host networking

no host PID

no hostPath

no Docker socket

The sandbox is intentionally isolated from host resources.

Module 4 — Runtime Protection

Runtime monitoring is implemented using Falco.

Custom sandbox rules detect suspicious activity such as:

Shell/process spawning — CRITICAL

Sensitive-file access — CRITICAL

Package-manager execution — WARNING

Unexpected tooling — WARNING

The detector:

monitoring/detector.py

is deterministic and detection-only.

It:

Parses Falco JSON events.

Checks whether the event belongs to the sandbox.

Classifies the event.

Writes alerts to the generated alert log.

Returns defined exit codes.

The detector does not modify workloads and does not use AI.

Module 5 — Automated Response

The response handler is implemented in:

monitoring/response.py

The response policy is deterministic and strictly scoped.

CRITICAL / ERROR

detect
  |
  v
isolate
  |
  v
replace
  |
  v
verify

The handler:

Isolates the affected sandbox Deployment.

Replaces the workload with a fresh pod using the same gated image/spec.

Waits for recovery.

Verifies rollout and application health.

Verifies the Module 3 security controls.

Records the incident.

WARNING

WARNING events are observed and logged only.

They are never handled destructively.

Unknown rules

Unknown rules receive no automatic response.

A severity label by itself is not sufficient to trigger a destructive action.

Out-of-scope workloads

Out-of-scope workloads are refused and recorded as skipped.

Hard workload scoping

Only:

namespace:  secure-container-sandbox
deployment: secure-container-sandbox

may be modified by the automated response handler.

Dry-run

The response handler supports:

--dry-run

Dry-run plans and records response steps without changing the cluster.

Incident audit

Generated incidents are recorded in:

monitoring/incidents/incident-log.jsonl

The audit information includes the event, severity, workload, response action,
step results, replacement status, and verification results.

Module 6 — Local Evidence Archive

Module 6 retains security artifacts locally on the host filesystem. Local
files are authoritative. An optional host-side mirror can copy the strict
evidence allow-list to a private Cloudflare R2 bucket using its
S3-compatible API (MinIO SDK). There is no AWS account, SDK, IAM,
CloudWatch, or AWS CLI profile in this project.

Retained locally:

monitoring/alerts/alert-log.jsonl — Module 4 runtime detections

monitoring/incidents/incident-log.jsonl — Module 5 incident audit records

monitoring/analysis/analysis-log.jsonl — Module 7 AI analysis records

docs/reports/*.md — advisory reports

monitoring/audit/ — tamper-evident audit chain

security/reports/ — Trivy vulnerability reports

Honest boundaries:

Generated artifacts are ignored by Git.

The dashboard reads these local files directly; it never uploads them.

Local retention is not off-host backup unless the optional R2 mirror is
configured and a real upload succeeds.

R2 credentials are required only for the optional mirror and are stored in
a gitignored local file or the process environment. The mirror is inert
until configured. Real R2 connectivity and synthetic upload/download/
SHA-256/duplicate prevention are live-verified; no real project evidence
has been uploaded. Scheduler remains stopped unless operator starts it.

The host scheduler runs every 60 seconds by default (configurable), retries
transient failures with capped backoff, records state in a SQLite ledger,
and never deletes local evidence. It cannot run inside the restricted pod
because Kubernetes egress is default-deny.

Module 7 — AI-Assisted Security Analysis

The AI layer provides advisory security analysis.

It is intentionally outside the enforcement path.

Implemented components:

ai/analysis.py
ai/prompts.py
ai/provider.py
ai/schemas.py
ai/providers/local_ollama.py
ai/providers/local_rulebased.py
scripts/analyze.ps1
scripts/analyze.sh
tests/test_ai_analysis.py

Analysis capabilities

The AI layer can:

analyze security incidents

summarize findings

triage runtime alerts

explain security events

identify relevant security context

provide remediation recommendations

produce structured analysis records

Provider abstraction

The project supports:

A local Ollama provider when available.

A deterministic rule-based provider as a fallback.

If the AI provider is unavailable or times out, the system falls back without
breaking the enforcement pipeline.

Security boundary

The AI layer:

does not invoke kubectl

does not scale workloads

does not delete workloads

does not deploy workloads

does not replace the vulnerability gate

does not override automated response decisions

does not become the source of truth for enforcement

Deterministic security controls remain authoritative.

Secret protection

Sensitive prompt content is redacted before analysis.

The analysis tests verify handling of:

API keys

passwords

credentials embedded in URLs

non-approved high-cardinality fields

Validation and Testing

The complete automated test suite currently contains:

83 tests

Run the full suite with:

python -m unittest discover -s tests -v

The completed validation covers:

Flask application health and root endpoints

vulnerability gate logic

real Trivy integration

Kubernetes/security-gate integration

Falco detector parsing and classification

runtime severity and exit-code behavior

automated response behavior

dry-run behavior

workload scoping

replacement verification

AI provider fallback

AI schema validation

AI secret redaction

AI non-authority boundaries

Local evidence artifact retention checks

Current full-suite result:

Ran 83 tests
OK

Live Validation

Module 4 and Module 5 were validated against the live Docker Desktop
Kubernetes cluster.

Runtime detection

The live runtime demonstration generated real suspicious events, including
shell spawning and sensitive-file access, while the legitimate application
health check did not generate a false-positive security alert.

Automated response

The live response demonstration validated:

NORMAL
  ->
ATTACK
  ->
DETECTION
  ->
RESPONSE
  ->
RECOVERY
  ->
AUDIT
  ->
SECURITY VERIFICATION

The CRITICAL event caused the sandbox workload to be isolated and replaced.

Recovery was confirmed by a new pod identity and a healthy application.

The Deployment was restored to one replica.

The sandbox namespace retained restricted Pod Security enforcement.

Unrelated workloads were not modified.

Local Evidence Archive

The archive is local to the host and is produced automatically by the detector,
responder, AI analysis, audit and vulnerability-scan modules.

An optional Cloudflare R2 mirror is configured through a gitignored local
file and run by a host-side scheduler (default 60 seconds). It uploads only
the strict evidence allow-list, verifies SHA-256, retries transient failures,
and leaves local artifacts untouched. Real R2 connectivity and synthetic
upload/download/SHA-256/duplicate prevention are live-verified; no real
project evidence has been uploaded. See docs/R2_ARCHIVE.md.

AI Analysis

PowerShell:

.\scripts\analyze.ps1

Shell:

./scripts/analyze.sh

The AI analysis is advisory-only and does not alter the Kubernetes cluster.

Quick Start — Development

1. Create a virtual environment

Windows PowerShell:

python -m venv .venv
.\.venv\Scripts\Activate.ps1

Linux/macOS:

python -m venv .venv
source .venv/bin/activate

2. Install dependencies

pip install -r requirements.txt

3. Run the application

python app/app.py

Application:

http://127.0.0.1:5000

Security Design Principles

The project follows these principles:

Defense in depth — multiple independent security controls.

Least privilege — workloads and cloud identities receive only required
permissions.

Deterministic enforcement — security decisions are made by explicit
code and policy.

Strict workload scoping — automated response can touch only the
intended sandbox workload.

Safe dry-run support — destructive operations can be planned without
modifying the environment.

Auditability — security activity and response decisions are recorded.

AI advisory boundary — AI provides analysis and recommendations but
never controls enforcement.

Local evidence separation — Module 6 retains artifacts locally and does not
become part of the enforcement decision path.

Secret hygiene — credentials and local configuration are excluded from
version control.

Automated validation — security behavior is covered by repeatable
tests.

Git and Generated Files

Generated and sensitive files are excluded from version control.

Examples include:

__pycache__/
.env
ai/.secrets/
monitoring/analysis/
monitoring/incidents/incident-log.jsonl
.trivy-cache/
security/reports/

The repository therefore keeps source code, policies, scripts, tests, and
documentation separate from local credentials and generated runtime data.

Project Status

Area

Status

Module 1 — Containerization

Complete

Module 2 — Vulnerability Shield

Complete

Module 3 — Secure Sandbox

Complete

Module 4 — Runtime Protection

Complete

Module 5 — Automated Response

Complete

Module 6 — Local Evidence Archive

Complete

Module 7 — AI-Assisted Analysis

Complete

Automated Tests

83 tests — OK

Live Runtime Validation

Completed

Live Automated Response Validation

Completed

Local evidence archive

Retained on the host

AI advisory layer

Implemented and tested

Current phase: Integration & Polish — all seven modules are implemented,
tested, and documented.