# Future Development Roadmap
## Secure Container Sandbox & Vulnerability Shield — Phase 2

**Date:** November 2026

---

## 1. Short-Term (6 months)

| Priority | Initiative | Status |
|----------|------------|--------|
| High | Multi-workload security support | In progress |
| High | RBAC programmatic validation for K8s manifests | In progress |
| Medium | Production-grade YAML parser for policy-as-code | Planned |
| Medium | Scheduled periodic security reports | Planned |
| Medium | Improved dashboard charting | Planned |

## 2. Medium-Term (6–12 months)

| Priority | Initiative | Status |
|----------|------------|--------|
| High | External threat intelligence feed importers (MISP, OpenCTI, TheHive) | Planned |
| High | Kubernetes admission webhook for policy enforcement | Planned |
| Medium | Multi-workload authorization boundaries | Planned |
| Medium | Automated recovery with health checks | Planned |
| Medium | Better dashboard data visualization | Planned |

## 3. Long-Term (12–24 months)

| Priority | Initiative | Status |
|----------|------------|--------|
| High | Regional ML/NLP model for automated incident classification | Not started |
| High | Cloud-native SIEM integration (open-source, low-cost) | Not started |
| Medium | Vulnerability feed automation (NVD, OSV) | Planned |
| Medium | Policy testing framework for policy-as-code | Planned |
| Medium | Disaster recovery automation workbook | Planned |
| Medium | Enhanced dashboard notifications (SMS, Slack, Teams) | Planned |

## 4. Research Directions

| Research area | Potential impact |
|---------------|------------------|
| ML-based anomaly detection in runtime alerts | Reduce false positives |
| Automated attack graph generation | Improve investigation efficiency |
| Supply-chain security automation | Reduce SBOM maintenance burden |
| Policy-as-code deployment verification | Real-time policy enforcement |
| Multi-tenant security analytics | Support enterprise deployments |

---

## 5. Contributing

We welcome contributions. Please see the README for contribution guidelines.
The project follows these principles:

- **Deterministic enforcement:** AI advisory only, never enforcement.
- **Fail closed:** Unverified AWS/credentials return 503.
- **Lightweight components:** No heavy SIEM or databases.
- **Local-first:** Local operation works without AWS.
- **Security by design:** Credentials outside source code; no fake features.
