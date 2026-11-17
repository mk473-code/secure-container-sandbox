# Phase 2 Coverage Matrix

Status of every requirement in the Phase 2 master spec against the actual
implementation in the `phase2/stage-09-attack-lab` branch (the integrated
top of the stacked draft PRs #2-#10).

Legend: **done** = implemented and tested; **partial** = implemented with
named limits; **gap** = not implemented; **laptop** = code ready, final
proof requires the owner's Kind cluster (see LAPTOP_RUNBOOK.md).

## Layers

### Layer 1 - Supply chain
- SBOM generation: done (deterministic, `supply_chain/`)
- Dependency vulnerability scanning: done (Trivy-based, existing + fixed)
- Secret detection: done (stage 4 fixed dead regexes; tests prove matches)
- Container image vulnerability analysis: done (existing Trivy gate, parked
  image-availability tests documented in docs/phase2/BASELINE.md)
- Dockerfile validation (non-root, read-only fs, capabilities, privilege
  escalation): done (`security/dockerfile_check.py`, static)
- Image signing / signature verification: **gap** (needs registry + keys;
  documented as future work)
- Image provenance: partial (SBOM + digest pinning; no SLSA attestation)
- Configurable deployment gates: partial (policy in code; not user-editable
  config file)

### Layer 2 - Container security
- Static Dockerfile/config checks: done (see Layer 1)
- Runtime container auditing: **laptop** (posture + Falco cover this live)
- Resource limits monitoring: partial (manifest limits checked statically)

### Layer 3 - Kubernetes security
- Security-context validation, resource limits, service exposure checks,
  posture assessment: done (`security/k8s_posture.py`, 17 tests)
- NetworkPolicies / RBAC validation / admission enforcement: partial
  (posture tool audits manifests; no new admission controller deployed)
- Unauthorized deployment detection: **gap**
- Permitted/denied network tests: **laptop**

### Layer 4 - Runtime detection
- 8 sandbox rules, severity classification, normalization, dedupe,
  freshness (stale events can never trigger responses), MITRE mapping,
  JSONL storage: done (stage 2 fixes; Falco nanosecond timestamp parsing
  fixed for Python 3.10)

### Layer 5 - Incident response
- Freshness gate, scope allowlist, policy evaluation, dry-run, duplicate
  prevention, isolate->replace->verify, rollback, incident recording: done
  (stage 3, 26 tests)
- Live authorized execution: **laptop**

### Layer 6 - Security intelligence / AI
- Rule-based deterministic fallback, provider abstraction, prompt
  redaction, analysis log: done (pre-existing + stage 8 chaining)
- Analysis records now hash-chained + dashboard-visible: done (stage 8)
- AI advisory-only boundary: done (no mutation imports; test enforced)
- Trend analysis / periodic reports / detection gap analysis: partial
  (investigation report gives per-case MITRE; no cross-time trend engine)

### Layer 7 - Hybrid cloud (AWS, optional)
- Existing S3/CloudWatch integration preserved, status endpoints honest
  (configured vs connected vs synchronized): done (pre-existing, preserved)
- Scheduled synchronization: **gap** (manual sync only)
- Local mode independent of AWS: done (verified - whole test suite runs
  with no AWS credentials)

### Layer 8 - Dashboard
- Real backend integration for Phase 2 data (audit, investigation,
  posture, supply chain, live status, AI analysis): done (stage 7+8)
- Honest live/historical/empty indicators: done
- Search/filtering, notifications, access control, full analytics: **gap**
- Automatic refresh: partial (manual refresh button + load; no polling
  loop, matching the existing dashboard's design)

## Advanced features (A-L)

- A Supply chain: partial (signing gap, see Layer 1)
- B MITRE ATT&CK: done (mapping, display in cases, technique export)
- C Investigation centre: done (timelines, correlation, classification,
  JSON/CSV/PDF export); lifecycle management + notes: **gap**
- D Tamper-evident audit: done (hash-chained incidents + analysis,
  verification function, tamper tests)
- E Threat intelligence: **gap** (spec says do not invent feeds; needs a
  real indicator source chosen by owner)
- F Policy-as-code: partial (posture checks in code; no central policy
  file format)
- G Disaster recovery: partial (response rollback); config backup/restore
  system: **gap**
- H Notifications: **gap**
- I Access control: partial (existing bearer token + rate limiting on
  sensitive API); RBAC roles/sessions: **gap**
- J Risk scoring: partial (k8s posture score 0-100 with per-check detail);
  composite explainable score: **gap**
- K Security analytics: partial (investigation aggregates; attack-lab
  latencies); full trend analytics: **gap**
- L Multi-workload: **gap** by design (explicit allowlist kept strict;
  spec forbids weakening it)

## Attack simulation lab (spec section 5)
- 6 scenarios (critical, duplicate burst, stale, out-of-scope, warning,
  unknown rule) with expected/actual/timestamps: done
  (`monitoring/attack_lab.py`), labeled **offline integration test**
- Live simulations on Kind with real Falco: **laptop**

## Testing and performance (spec section 6)
- 150+ unit/integration/API tests incl. stale rejection, workload
  authorization, audit integrity, AI fallback, AWS-disabled paths: done
- Detection/response decision latency measured: done (attack-lab report,
  offline)
- CPU/memory/storage/API benchmarks: **laptop** (meaningful only on the
  target machine)

## Dashboard sections (spec section 9)
- Runtime Security section (posture, detections, incidents, response,
  audit, AI, supply chain): done
- Threat intelligence, analytics, settings, reports pages: **gap**
  (folded into existing sections where data exists; no decorative pages
  added, per spec)

## Acceptance criteria (spec section 13)
- Phase 1 preserved: done (all changes additive; only app.py registration
  + detector/response fixes touch Phase 1 files)
- Core runtime workflow, genuine events, stale rejection, unauthorized
  blocked, verified responses, accurate incidents: code done, **laptop**
  for live proof
- Dashboard reflects actual backend state: done (honest empty states)
- Supply chain works: done
- K8s policies tested: done (static), live denied/permitted: **laptop**
- Audit integrity: done
- AI advisory-only: done
- Local mode independent: done
- Hybrid AWS verified: **blocked on owner credentials** (spec allows;
  documented)
- Repeatable simulations: done (attack lab)
- Actual measurements: done offline; live: **laptop**
- Tests pass: done (CI green on every stage; parked image tests documented)
- Docs reflect reality: this file + runbook
