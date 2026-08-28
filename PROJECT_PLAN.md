# Secure Container Sandbox — Project Plan

## 1. Project Objective

Build a layered, defense-in-depth container sandbox that can safely
execute untrusted workloads. The system validates container images before
deployment, isolates them at runtime through Kubernetes, monitors their
behavior for suspicious activity, and automatically responds to detected
threats — augmented by an AI analysis layer that interprets findings and
recommends actions while never acting as the sole enforcement mechanism.

## 2. Problem Statement

Modern development teams ship containerized applications faster than
ever, but container supply-chain and runtime risks remain significant:
vulnerable base images are deployed, containers run with excessive
privileges, anomalous runtime behavior goes undetected, and incident
response is slow and manual. There is a need for an integrated,
automated pipeline that combines deterministic security controls with
AI-assisted analysis to protect a container workload end-to-end.

## 3. Proposed Solution

A five-module pipeline implemented incrementally across development
phases:

- **Build & Containerize** a Flask application into a minimal Docker
  image.
- **Scan & Gate** the image with Trivy; prevent unsafe images from
  reaching the cluster through policy checks.
- **Deploy & Isolate** workloads on Kubernetes with restricted
  permissions, pod security standards, and resource limits.
- **Monitor & Detect** runtime activity using runtime security tooling
  to identify suspicious behavior.
- **Respond & Recover** by isolating or stopping compromised containers
  and replacing them with clean instances — guided by deterministic
  policies and AI-assisted analysis.

An AI layer supports **reporting and recommendations** (vulnerability
report analysis, runtime alert triage, security explanations, incident
summarization, and remediation advice). Deterministic controls
(Trivy policies, Kubernetes Policy-as-Code, runtime policy engines)
remain the authoritative enforcement layer.

## 4. Five Modules

| Module | Name | Goal | Key Technologies |
|--------|------|------|------------------|
| 1 | Containerization | Package the Flask application into a reproducible, versioned Docker image. | Docker, Python, Flask | **Complete** |
| 2 | Vulnerability Shield | Scan images for CVEs and block unsafe images from deployment. | Trivy (Docker container), policy gates | **Complete** |
| 3 | Secure Sandbox | Run containers on Kubernetes with least-privilege isolation. | Kubernetes, RBAC, PSP/PSA, OPA/Gatekeeper, resource limits | **Complete** |
| 4 | Runtime Protection | Detect anomalous or malicious container behavior at runtime. | Falco, eBPF, syscall tracing, audit logs | Planned |
| 5 | Automated Response | Isolate/stop compromised containers and deploy clean replacements. | Kubernetes API, Bash, CI/CD hooks, AI triage | Planned |

## 5. Planned Technologies

- **Languages / Frameworks:** Python, Flask, Bash
- **Container / Orchestration:** Docker, Kubernetes (kind/k3s for local dev)
- **Security Scanning:** Trivy, Grype, Syft
- **Policy / Governance:** Kubernetes Policy-as-Code (OPA/Gatekeeper)
- **Runtime Security:** Falco, eBPF-based tooling
- **Observability:** Logging, metrics, audit
- **Infrastructure:** Linux, Cloud Container Registry, AWS (later stage)
- **AI Layer:** LLM-assisted analysis and recommendations (not a sole
  enforcement mechanism)
- **Version Control / CI:** Git, GitHub

## 6. AI Layer

AI is used to:

- Analyze vulnerability scan reports and summarize risk.
- Triage runtime security alerts and reduce noise.
- Provide clear security explanations for findings.
- Summarize incidents for human review.
- Recommend remediation actions and hardening suggestions.

**Principle:** AI augments — it never replaces — deterministic security
policies. All deployment and response actions are enforced by code and
policy, with AI input reviewed by the team or surfaced as recommendations.

## 7. Cloud Integration (Planned, Later Stage)

Cloud services (AWS) and a managed Cloud Container Registry are planned
for integration in a later phase (after the sandbox is proven locally).
This includes IAM identity, managed Kubernetes (EKS), container registry
scanning, and cloud-native monitoring — to be designed and documented
during the relevant phase.

## 8. Four-Member Team

A four-member academic team is assumed for this project:

| Role | Responsibilities |
|------|------------------|
| Member 1 | Containerization, Docker, CI/CD, build pipeline |
| Member 2 | Vulnerability Shield, image scanning, policy gates |
| Member 3 | Secure Sandbox (Kubernetes), RBAC, resource limits |
| Member 4 | Runtime Protection, monitoring, automated response |

Roles are flexible — the small team size encourages collaboration across
modules and shared ownership of quality, testing, and documentation.

## 9. Target Completion

**November 3/4, 2026.** All five modules are expected to be functional,
tested, and documented by this date.

## 10. Development Phases

| Phase | Focus | Deliverables |
|-------|-------|--------------|
| Phase 1 | Foundation | Directory structure, minimal Flask app, Dockerfile, CI-ready scaffolding, project plan, README | **Complete** |
| Phase 2 | Module 1 — Containerization | Non-root Docker image, versioned tag (v1), automated tests, Git checkpoint | **Complete** |
| Phase 3 | Module 2 — Vulnerability Shield | Trivy scan pipeline, security gate (HIGH/CRITICAL), JSON report, gate tests | **Complete** |
| Phase 4 | Module 3 — Secure Sandbox | Kubernetes deployment with restricted permissions and resource limits | **Complete** |
| Phase 5 | Runtime Protection | Runtime monitoring, alert detection |
| Phase 6 | Automated Response | Isolation/stop logic, clean replacement, AI triage |
| Phase 7 | Integration & Polish | End-to-end pipeline, documentation, final reports, presentation |

## 11. Current Status

**Phase 1 — Foundation (COMPLETE).** Established the clean project
scaffolding, minimal Flask application, basic Dockerfile, dependency
manifest, Git/Docker ignore files, and project planning documents.

**Phase 2 / Module 1 — Containerization (COMPLETE).** Packaged the
Flask application into a clean, non-root Docker image tagged
`secure-container-sandbox:v1`. Added automated tests. Established a
Git checkpoint.

**Phase 3 / Module 2 — Vulnerability Shield (COMPLETE).** Implemented the
Trivy-based security gate and approved by the project architect:

- Scan Docker images using the official `aquasec/trivy` container image
  (no Trivy installation on the Windows host).
- Enforce a deterministic severity threshold of **HIGH** and **CRITICAL**.
- Use Trivy's `--exit-code 1` flag for CI/CD-ready exit codes.
- Generate machine-readable JSON reports saved to `security/reports/`.
- Implement `security/gate.py` with testable gate logic.
- Provide cross-platform wrapper scripts (`scripts/scan-image.sh`,
  `scripts/scan-image.ps1`).
- Add unit and integration tests for the gate logic.
- Git checkpoint: `7e49649` "Complete Module 2 vulnerability shield".

**Phase 4 / Module 3 — Secure Sandbox (COMPLETE).** Implemented and
validated against the live Docker Desktop Kubernetes cluster:

- `k8s/namespace.yaml` — dedicated `secure-container-sandbox` namespace
  with Pod Security Standards (`enforce/audit/warn: restricted`).
- `k8s/deployment.yaml` — hardened Deployment of
  `secure-container-sandbox:v1` with `imagePullPolicy: IfNotPresent`
  (uses the local Docker Desktop image store; no registry push):
  - pod securityContext: `runAsNonRoot: true`, `runAsUser: 100`,
    `runAsGroup: 101`, `seccompProfile: RuntimeDefault`
  - container securityContext: `allowPrivilegeEscalation: false`,
    `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`
  - resource requests 100m/64Mi, limits 500m/256Mi
  - readiness + liveness probes on `GET /health` (port 5000)
  - writable `/tmp` provided by a 16Mi `emptyDir` (root FS read-only)
  - no privileged mode, no hostNetwork/hostPID, no hostPath,
    no Docker socket
- `k8s/service.yaml` — LoadBalancer Service; Docker Desktop's bundled
  cloud provider (desktop-cloud-provider-kind) maps the external IP to
  the local host, so the app is reachable at `http://localhost:5000`.
  Not exposed publicly.
- `scripts/verify-sandbox.sh` — live-cluster verification (~24 checks)
  of namespace, workload, service, health endpoint, security context,
  resources, and probes.

**Validation results (all passed):**

- Cluster `desktop-control-plane` Ready (Kubernetes v1.35.5).
- Namespace Active with Pod Security `restricted` enforced.
- Deployment `1/1` Available; pod `1/1 Running`.
- Service LoadBalancer allocated (`172.18.0.5` → localhost).
- `GET http://localhost:5000/` and `/health` respond correctly
  (`{"status":"healthy"}`).
- All security-context checks pass against the live Deployment spec
  (non-root, no privilege escalation, ALL capabilities dropped,
  read-only root FS, RuntimeDefault seccomp, not privileged, no
  hostNetwork/hostPID).
- All resource request/limit checks pass.
- Both probes target `/health` on port 5000.
- Process identity verified inside the running pod:
  `uid=100(appuser) gid=101(appuser)` — genuinely non-root at runtime.

Modules 4–5 remain planned and are not yet implemented.

