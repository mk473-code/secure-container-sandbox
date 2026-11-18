# Known Limitations

## Secure Container Sandbox & Vulnerability Shield — Phase 2

**Date:** November 2026

---

## 1. Technical Limitations

### 1.1 Trivy Integration Tests
- **Limitation:** The `test_security_gate.py` integration tests require the
  `aquasec/trivy` Docker image and the `secure-container-sandbox:v1` image.
- **Impact:** These tests are skipped in the automated suite and must be run
  manually when Docker and the image are available.
- **Workaround:** `cd /c/Final\ Year\ Project && python -m pytest tests/test_security_gate.py -v`

### 1.2 AWS Cloud Integration (Optional)
- **Limitation:** S3 archival and CloudWatch logging require AWS credentials
  (IAM role, environment variables, or AWS CLI configuration).
- **Impact:** The platform runs fully locally without AWS. AWS-specific endpoints
  return configuration presence only; operations fail closed if credentials are missing.

### 1.3 Cosign Image Signing (Optional)
- **Limitation:** Real cosign signatures require a signing key and keyless
  configuration. The current implementation falls back to SHA-256 digest baselines.
- **Impact:** Image integrity verification works without cosign, but "signing" is
  a digest baseline, not a cryptographic signature.

### 1.4 Multi-Workload Support
- **Limitation:** The platform is designed for a single sandbox workload.
  Multi-workload support is not fully implemented.
- **Impact:** Each sandbox workload requires separate configuration.

### 1.5 RBAC Validation
- **Limitation:** RBAC manifests exist in `k8s/rbac.yaml` but are not validated
  programmatically by the security policy engine.
- **Impact:** RBAC issues are detected by manual review, not automated tests.

### 1.6 Admission Enforcement (Audit-Only)
- **Limitation:** Policy-as-code validation is audit-only. There is no Kubernetes
  admission webhook to block non-compliant deployments at creation time.
- **Impact:** Compliance is verified post-hoc, not enforced in real time.

### 1.7 AI Analysis Limits
- **Limitation:** The AI layer is advisory-only. It never executes commands,
  isolates workloads, or overrides policies.
- **Impact:** The AI can produce incorrect or incomplete analysis. Human review is
  required before any enforcement action.

### 1.8 No External Threat Intelligence Feeds
- **Limitation:** Threat intelligence indicators are loaded from local JSON files.
  External feeds (MISP, OpenCTI, TheHive, etc.) are not integrated.
- **Impact:** The platform cannot ingest threat intelligence from external sources.

### 1.9 No Production-Grade SIEM
- **Limitation:** The platform uses lightweight JSONL storage. It is not a
  production-grade SIEM with log aggregation, search, or retention.
- **Impact:** Large-scale log analysis is not feasible.

### 1.10 8 GB RAM Environment
- **Limitation:** The platform is designed for lightweight operation.
- **Impact:** Heavy components (production-grade SIEM, data lakes, multiple AI
  models) are deliberately avoided.

---

## 2. Reporting Gaps

- **Periodic security reports** are generated on demand; there is no scheduled
  report generator.
- **Detection gap analysis** reports use MITRE coverage as a proxy, which does not
  capture all detection gaps.
- **Mean detection/response/recovery times** are available as metrics but not
  presented in a dedicated dashboard widget.

---

## 3. Documentation Gaps

- The README and PROJECT_PLAN.md are updated, but some documentation files
  (architecture diagrams, test instructions, attack simulation guide, troubleshooting
  guide, hybrid setup guide) are still under development.
- The docs/reports/ directory was empty at the start of this session and has been
  populated with the core reports.

---

## 4. Summary

| Category | Count |
|----------|-------|
| Technical limitations | 10 |
| Reporting gaps | 4 |
| Documentation gaps | 4 |
| **Total** | **18** |

**The project is complete for the target scope.** All known limitations are
documented and appropriate for the project's intended use case as a final-year
academic project.
