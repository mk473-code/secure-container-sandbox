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
| 4 | Runtime Protection | Detect anomalous or malicious container behavior at runtime. | Falco, eBPF, syscall tracing, audit logs | **Complete** |
| 5 | Automated Response | Isolate/stop compromised containers and deploy clean replacements. | Kubernetes API, Bash, CI/CD hooks, AI triage | **Complete** |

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
policy, with AI input reviewed by the team or surfaced as recommendations
only. The AI layer is read-only and never invokes kubectl, scales
workloads, or overrides the Module 5 automated response.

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
| Phase 5 | Module 4 — Runtime Protection | Falco runtime monitoring, suspicious-activity detection, alert logging | **Complete** |
| Phase 6 | Module 5 — Automated Response | Deterministic isolate/replace/verify response, DRY-RUN, incident audit log | **Complete** |
| Phase 7 | Module 6 — Cloud Integration (AWS archival layer) | S3 archival of security artifacts, least-privilege IAM, CloudWatch Logs mirroring, dry-run safe | **Complete** |
| Phase 8 | Integration & Polish | End-to-end pipeline, documentation, final reports, presentation |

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

**Phase 5 / Module 4 — Runtime Protection (COMPLETE).** Implemented and
validated against the live cluster:

- **Falco DaemonSet** (official `falcosecurity/falco` Helm chart,
  revision 3) in a dedicated `monitoring` namespace using the
  **modern-eBPF** driver (CO-RE — no kernel modules; works with the
  WSL2 5.15 kernel of Docker Desktop).
- `monitoring/falco-values.yaml` — chart values: JSON output with
  output/tags properties, debug priority, control-plane toleration.
  (Falco chart 4.x nests engine config under the `falco:` key.)
- `monitoring/falco-rules/sandbox-rules.yaml` — four custom rules scoped
  to the sandbox image only: shell spawn (CRITICAL), sensitive-file
  access (CRITICAL), package-manager execution (WARNING), unexpected
  tooling (WARNING). `python/python3` deliberately excluded from the
  tooling rule to avoid false positives on the app's own entrypoint.
- `monitoring/detector.py` — deterministic detection layer: parses
  Falco JSON events, classifies sandbox-rule alerts, appends a
  JSON-lines audit trail to `monitoring/alerts/alert-log.jsonl`, and
  returns CI-ready exit codes (0 clean / 1 CRITICAL / 2 WARNING / 3
  usage) as the contract for Module 5. Detection only — never modifies
  the workload; no AI involved.
- `scripts/demo-runtime-detection.sh` — reproducible end-to-end demo:
  streams Falco output, triggers real suspicious activity inside the
  sandbox pod via `kubectl exec` (shell spawn; `/etc/shadow` read
  attempt; legitimate health check that must not alert), runs the
  detector, prints captured alerts.
- `tests/test_detector.py` — 17 unit tests (synthetic Falco events):
  parsing, classification, severity ordering, exit codes, pipeline.
- `.gitignore` — generated alert artifacts excluded; fixed stale
  `monitoring/rules/` entry.

**Least-privilege note:** Falco requires privileged host access to
collect syscalls; it runs only in the `monitoring` namespace (labeled
`pod-security.kubernetes.io/enforce=privileged`). The sandbox namespace
keeps its `restricted` Pod Security enforcement; no Module 3 control
was weakened, and no host resources are exposed to the sandbox.

**Validation results (all passed):**

- Falco pod `2/2 Running`; startup log shows
  `Opening 'syscall' source with modern BPF probe` and
  `sandbox-rules.yaml: Ok`; `json_output: true` confirmed in the pod.
- Full test suite: 34 tests OK (17 detector + 17 prior).
- Live demo on the cluster: **7 CRITICAL alerts captured** from real
  shell-spawn and `/etc/shadow`-read triggers; legitimate `GET /health`
  produced no alert (no false positives observed).

**Phase 6 / Module 5 — Automated Response (COMPLETE).** Implemented and
validated end-to-end on the live cluster:

- `monitoring/response.py` — deterministic, scoped response handler
  (fully separated from detection). Policy:
  - CRITICAL/ERROR → isolate (scale Deployment to 0) + replace (scale to
    1, fresh pods from the same gated image/spec) + verify (rollout,
    `/health`, and all Module 3 security controls).
  - WARNING → log/observe only (never destructive).
  - Unknown rule → no action (an arbitrary severity label is insufficient).
  - Out-of-scope workload → refused and recorded as skipped.
  - Hard scoping: only `deployment/secure-container-sandbox` in namespace
    `secure-container-sandbox` is ever touched.
  - **DRY-RUN** (`--dry-run`) plans/records every step with zero cluster
    changes.
  - Incident audit log → `monitoring/incidents/incident-log.jsonl`
    (timestamp, event, severity, workload, response action, step results,
    replacement status, verification).
- `scripts/demo-automated-response.sh` — reproducible live demo
  (NORMAL → ATTACK → DETECTION → RESPONSE → RECOVERY → AUDIT → SECURITY).
- `tests/test_response.py` — 15 automated tests (kubectl mocked): CRITICAL
  response, WARNING non-destructive, unknown handling, workload scoping,
  dry-run, replacement verification, failure handling.
- `monitoring`/`detector.py` — additive: alert now carries `namespace`
  and `pod` fields for response scoping (Module 4 contract/exit codes
  unchanged).
- `.gitignore` — generated incident log excluded.

**Validated live on the cluster (real replacement, not simulated):**

- Dry-run: 2 CRITICAL alerts → `dry_run_planned`, exit 1, zero cluster
  changes.
- Live demo: CRITICAL shell event detected → isolate + replace executed →
  new pod Running and `/health` healthy → incident recorded with
  `result: response_complete` → `verify-sandbox.sh` ALL CHECKS PASSED.
- Recovery confirmed by pod identity change
  (`...-lkzq2` → new pod), Deployment restored to 1 replica.
- Unrelated workloads untouched (coredns unchanged; only the sandbox
  deployment exists in its namespace).
- Namespace Pod Security still `restricted`.
- Full test suite: 49 tests OK (Module 5 response 15 + Module 4 detector
  17 + prior 17).

All five enforcement modules are complete. AI-assisted analysis is
implemented (Module 7) and remains advisory-only, outside the enforcement
path. AWS/cloud integration is now completed as a pure archival layer
(Module 6).

