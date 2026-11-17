# Phase 2 Coverage Matrix

Status of every requirement in the Phase 2 master spec against the actual
implementation in the `phase2/stage-22-docs` branch (the integrated top
of the stacked draft PRs #2-#23; stage 22 is docs-only over stage 21).

Legend: **done** = implemented and tested; **partial** = implemented with
named limits; **gap** = not implemented; **laptop** = code ready, final
proof requires the owner's Kind cluster (see LAPTOP_RUNBOOK.md);
**owner** = implemented but disabled/unconfigured until the owner supplies
credentials or config.

## Layers

### Layer 1 - Supply chain
- SBOM generation: done (deterministic, `supply_chain/`)
- Dependency vulnerability scanning: done (Trivy-based, existing + fixed)
- Secret detection: done (stage 4 fixed dead regexes; tests prove matches)
- Container image vulnerability analysis: done (existing Trivy gate, parked
  image-availability tests documented in docs/phase2/BASELINE.md)
- Dockerfile validation (non-root, read-only fs, capabilities, privilege
  escalation): done (`security/dockerfile_check.py`, static)
- Image signing: **owner** (stage 17 adds `.github/workflows/sign-image.yml`:
  manual-dispatch, keyless cosign signing; no signing run has executed -
  it needs a pushed image + registry credentials chosen by the owner)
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
- Unauthorized deployment detection: done (stage 16
  `monitoring/workload_guard.py`: flags deployments outside the authorized
  scope with reasons, image-family scoping, exceptions; observe-only, it
  never deletes workloads; live watch is **laptop**)
- Permitted/denied network tests: **laptop**

### Layer 4 - Runtime detection
- 8 sandbox rules, severity classification, normalization, dedupe,
  freshness (stale events can never trigger responses), MITRE mapping,
  JSONL storage: done (stage 2 fixes; Falco nanosecond timestamp parsing
  fixed for Python 3.10)
- Provenance fail-closed: done (stage 11-12: untagged/unknown origin is
  never promoted to genuine Falco; test data is labeled through data, API
  and UI; live mode only from the explicitly configured collection path;
  source state exposed separately from heartbeat)

### Layer 5 - Incident response
- Freshness gate, scope allowlist, policy evaluation, dry-run, duplicate
  prevention, isolate->replace->verify, rollback, incident recording: done
  (stage 3, 26 tests)
- Watermark persistence only on safe successful processing: done (stage 12)
- Live authorized execution: **laptop**

### Layer 6 - Security intelligence / AI
- Rule-based deterministic fallback, provider abstraction, prompt
  redaction, analysis log: done (pre-existing + stage 8 chaining)
- Analysis records hash-chained + dashboard-visible: done (stage 8)
- AI advisory-only boundary: done (no mutation imports; test enforced)
- Trend analysis / periodic reports / detection gap analysis: partial
  (stage 15 analytics summarizes windows; investigation report gives
  per-case MITRE; no cross-time trend engine)

### Layer 7 - Hybrid cloud (AWS, optional)
- Existing S3/CloudWatch integration preserved, status endpoints honest
  (configured vs connected vs synchronized): done (pre-existing, preserved)
- Scheduled synchronization: **owner** (stage 21
  `scripts/sync-schedule.sh`: --once/--interval wrapper that fails closed
  with zero AWS calls until `monitoring/aws/.env` has AWS_BUCKET +
  AWS_REGION; no scheduled run has executed - owner credentials required)
- Local mode independent of AWS: done (verified - whole test suite runs
  with no AWS credentials)

### Layer 8 - Dashboard
- Real backend integration for Phase 2 data (audit, investigation,
  posture, supply chain, live status, AI analysis, analytics, threat
  intel): done (stages 7, 8, 11-13, 15)
- Honest live/historical/test-data/empty indicators: done (stages 11-12;
  rendered-pixel verified)
- Analytics card: done (stage 15, `/api/phase2/analytics`)
- Search/filtering: **gap** (list views only, no filter UI)
- Notifications panel: **gap** (backend notifier exists, stage 19; no
  dashboard notification UI)
- Access control in effect: **gap** (stage 14 RBAC is implemented but
  DISABLED BY DEFAULT; the API stays loopback-only/unconfigured, so no
  access-control claim is made until the owner enables and tests it)
- Automatic refresh: partial (manual refresh button + load; no polling
  loop, matching the existing dashboard's design)

## Advanced features (A-L)

- A Supply chain: partial (signing owner-run, see Layer 1)
- B MITRE ATT&CK: done (mapping, display in cases, technique export)
- C Investigation centre: done (timelines, correlation, classification,
  JSON/CSV/PDF export); lifecycle management + notes: **gap**
- D Tamper-evident audit: done (hash-chained incidents + analysis,
  verification function, tamper tests)
- E Threat intelligence: done (stage 13 `monitoring/threat_intel.py`:
  local indicator list matched against alerts, match records + dashboard
  card; no invented feeds - the owner supplies the indicator source)
- F Policy-as-code: partial (posture checks in code; no central policy
  file format)
- G Disaster recovery: done (stage 20 `scripts/backup-state.sh` /
  `restore-state.sh`: verified local tar.gz + sha256 manifest, traversal
  rejection, overwrite guard, dry-run; off-host copies remain the
  operator's job)
- H Notifications: **owner** (stage 19 `monitoring/notifier.py`: webhook
  notifications after incidents, DISABLED BY DEFAULT until the operator
  writes `monitoring/notify-config.json` with enabled + webhook_url; no
  external send has ever been made)
- I Access control: **owner** (stage 14 RBAC roles/tokens implemented but
  disabled by default; not in effect - API remains loopback/unconfigured)
- J Risk scoring: partial (k8s posture score 0-100 with per-check detail;
  no composite explainable score)
- K Security analytics: done (stage 15 `monitoring/analytics.py`:
  severity/rule/origin counts, detection-to-incident latency median,
  dashboard card); full trend analytics: partial
- L Multi-workload: done (stage 18 `monitoring/workload_config.py`:
  per-namespace respond/observe policy and severity overrides from
  config; observe-only namespaces are never acted on; default stays the
  strict single-namespace allowlist)

## Attack simulation lab (spec section 5)
- 6 scenarios (critical, duplicate burst, stale, out-of-scope, warning,
  unknown rule) with expected/actual/timestamps: done
  (`monitoring/attack_lab.py`), labeled **offline integration test**
- Live simulations on Kind with real Falco: **laptop**

## Testing and performance (spec section 6)
- 321 tests discovered across the full tracked test inventory (base
  906f423 files plus all Phase 2 additions): 321 pass with 0 failures,
  with the single documented exclusion
  `tests/test_security_gate.py::SecurityGateIntegrationTestCase`
  (requires local Docker/Trivy images; CI deselects it the same way).
  CI is green on every stage tip, runs through #105+ (stage 21).
- Detection/response decision latency measured: done (attack-lab report,
  offline)
- CPU/memory/storage/API benchmarks: **laptop** (meaningful only on the
  target machine)

## Dashboard sections (spec section 9)
- Runtime Security section (posture, detections, incidents, response,
  audit, AI, supply chain, analytics, threat intel): done
- Settings/reports pages: **gap** (folded into existing sections where
  data exists; no decorative pages added, per spec)

## Acceptance criteria (spec section 13)
- Phase 1 preserved: done (all changes additive; only app.py registration
  + detector/response fixes touch Phase 1 files)
- Core runtime workflow, genuine events, stale rejection, unauthorized
  blocked, verified responses, accurate incidents: code done, **laptop**
  for live proof
- Dashboard reflects actual backend state: done (honest labels for
  live/historical/test/unknown)
- Supply chain works: done (signing workflow owner-run)
- K8s policies tested: done (static), live denied/permitted: **laptop**
- Audit integrity: done
- AI advisory-only: done
- Local mode independent: done
- Hybrid AWS verified: **owner** (spec allows; wrapper ships disabled)
- Repeatable simulations: done (attack lab)
- Actual measurements: done offline; live: **laptop**
- Tests pass: done (CI green on every stage; parked image tests
  documented)
- Docs reflect reality: this file + runbook

## Remaining gaps (explicit, not hidden)
1. Investigation lifecycle management + notes (C)
2. Dashboard search/filter UI, notification panel (Layer 8)
3. Central policy file format (F)
4. Composite risk score (J); cross-time trend engine (Layer 6/K)
5. SLSA attestation; user-editable gate config (Layer 1)
6. Live Kind proof of the full chain (owner machine, LAPTOP_RUNBOOK.md)
7. Enabling + testing RBAC before any non-loopback API exposure (I)
8. Enabling notifications/AWS sync/signing with owner credentials
   (H, Layer 7, Layer 1)
# Phase 2 Coverage Matrix

Status of every requirement in the Phase 2 master spec against the actual
implementation in the `phase2/stage-21-aws-sync-schedule` branch (the
integrated top of the stacked draft PRs #2-#22).

Legend: **done** = implemented and tested; **partial** = implemented with
named limits; **gap** = not implemented; **laptop** = code ready, final
proof requires the owner's Kind cluster (see LAPTOP_RUNBOOK.md);
**owner** = implemented but disabled/unconfigured until the owner supplies
credentials or config.

## Layers

### Layer 1 - Supply chain
- SBOM generation: done (deterministic, `supply_chain/`)
- Dependency vulnerability scanning: done (Trivy-based, existing + fixed)
- Secret detection: done (stage 4 fixed dead regexes; tests prove matches)
- Container image vulnerability analysis: done (existing Trivy gate, parked
  image-availability tests documented in docs/phase2/BASELINE.md)
- Dockerfile validation (non-root, read-only fs, capabilities, privilege
  escalation): done (`security/dockerfile_check.py`, static)
- Image signing: **owner** (stage 17 adds `.github/workflows/sign-image.yml`:
  manual-dispatch, keyless cosign signing; no signing run has executed -
  it needs a pushed image + registry credentials chosen by the owner)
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
- Unauthorized deployment detection: done (stage 16
  `monitoring/workload_guard.py`: flags deployments outside the authorized
  scope with reasons, image-family scoping, exceptions; observe-only, it
  never deletes workloads; live watch is **laptop**)
- Permitted/denied network tests: **laptop**

### Layer 4 - Runtime detection
- 8 sandbox rules, severity classification, normalization, dedupe,
  freshness (stale events can never trigger responses), MITRE mapping,
  JSONL storage: done (stage 2 fixes; Falco nanosecond timestamp parsing
  fixed for Python 3.10)
- Provenance fail-closed: done (stage 11-12: untagged/unknown origin is
  never promoted to genuine Falco; test data is labeled through data, API
  and UI; live mode only from the explicitly configured collection path;
  source state exposed separately from heartbeat)

### Layer 5 - Incident response
- Freshness gate, scope allowlist, policy evaluation, dry-run, duplicate
  prevention, isolate->replace->verify, rollback, incident recording: done
  (stage 3, 26 tests)
- Watermark persistence only on safe successful processing: done (stage 12)
- Live authorized execution: **laptop**

### Layer 6 - Security intelligence / AI
- Rule-based deterministic fallback, provider abstraction, prompt
  redaction, analysis log: done (pre-existing + stage 8 chaining)
- Analysis records hash-chained + dashboard-visible: done (stage 8)
- AI advisory-only boundary: done (no mutation imports; test enforced)
- Trend analysis / periodic reports / detection gap analysis: partial
  (stage 15 analytics summarizes windows; investigation report gives
  per-case MITRE; no cross-time trend engine)

### Layer 7 - Hybrid cloud (AWS, optional)
- Existing S3/CloudWatch integration preserved, status endpoints honest
  (configured vs connected vs synchronized): done (pre-existing, preserved)
- Scheduled synchronization: **owner** (stage 21
  `scripts/sync-schedule.sh`: --once/--interval wrapper that fails closed
  with zero AWS calls until `monitoring/aws/.env` has AWS_BUCKET +
  AWS_REGION; no scheduled run has executed - owner credentials required)
- Local mode independent of AWS: done (verified - whole test suite runs
  with no AWS credentials)

### Layer 8 - Dashboard
- Real backend integration for Phase 2 data (audit, investigation,
  posture, supply chain, live status, AI analysis, analytics, threat
  intel): done (stages 7, 8, 11-13, 15)
- Honest live/historical/test-data/empty indicators: done (stages 11-12;
  rendered-pixel verified)
- Analytics card: done (stage 15, `/api/phase2/analytics`)
- Search/filtering: **gap** (list views only, no filter UI)
- Notifications panel: **gap** (backend notifier exists, stage 19; no
  dashboard notification UI)
- Access control in effect: **gap** (stage 14 RBAC is implemented but
  DISABLED BY DEFAULT; the API stays loopback-only/unconfigured, so no
  access-control claim is made until the owner enables and tests it)
- Automatic refresh: partial (manual refresh button + load; no polling
  loop, matching the existing dashboard's design)

## Advanced features (A-L)

- A Supply chain: partial (signing owner-run, see Layer 1)
- B MITRE ATT&CK: done (mapping, display in cases, technique export)
- C Investigation centre: done (timelines, correlation, classification,
  JSON/CSV/PDF export); lifecycle management + notes: **gap**
- D Tamper-evident audit: done (hash-chained incidents + analysis,
  verification function, tamper tests)
- E Threat intelligence: done (stage 13 `monitoring/threat_intel.py`:
  local indicator list matched against alerts, match records + dashboard
  card; no invented feeds - the owner supplies the indicator source)
- F Policy-as-code: partial (posture checks in code; no central policy
  file format)
- G Disaster recovery: done (stage 20 `scripts/backup-state.sh` /
  `restore-state.sh`: verified local tar.gz + sha256 manifest, traversal
  rejection, overwrite guard, dry-run; off-host copies remain the
  operator's job)
- H Notifications: **owner** (stage 19 `monitoring/notifier.py`: webhook
  notifications after incidents, DISABLED BY DEFAULT until the operator
  writes `monitoring/notify-config.json` with enabled + webhook_url; no
  external send has ever been made)
- I Access control: **owner** (stage 14 RBAC roles/tokens implemented but
  disabled by default; not in effect - API remains loopback/unconfigured)
- J Risk scoring: partial (k8s posture score 0-100 with per-check detail;
  no composite explainable score)
- K Security analytics: done (stage 15 `monitoring/analytics.py`:
  severity/rule/origin counts, detection-to-incident latency median,
  dashboard card); full trend analytics: partial
- L Multi-workload: done (stage 18 `monitoring/workload_config.py`:
  per-namespace respond/observe policy and severity overrides from
  config; observe-only namespaces are never acted on; default stays the
  strict single-namespace allowlist)

## Attack simulation lab (spec section 5)
- 6 scenarios (critical, duplicate burst, stale, out-of-scope, warning,
  unknown rule) with expected/actual/timestamps: done
  (`monitoring/attack_lab.py`), labeled **offline integration test**
- Live simulations on Kind with real Falco: **laptop**

## Testing and performance (spec section 6)
- 321 tests discovered across the full tracked test inventory (base
  906f423 files plus all Phase 2 additions): 321 pass with 0 failures,
  with the single documented exclusion
  `tests/test_security_gate.py::SecurityGateIntegrationTestCase`
  (requires local Docker/Trivy images; CI deselects it the same way).
  CI is green on every stage tip, runs through #105+ (stage 21).
- Detection/response decision latency measured: done (attack-lab report,
  offline)
- CPU/memory/storage/API benchmarks: **laptop** (meaningful only on the
  target machine)

## Dashboard sections (spec section 9)
- Runtime Security section (posture, detections, incidents, response,
  audit, AI, supply chain, analytics, threat intel): done
- Settings/reports pages: **gap** (folded into existing sections where
  data exists; no decorative pages added, per spec)

## Acceptance criteria (spec section 13)
- Phase 1 preserved: done (all changes additive; only app.py registration
  + detector/response fixes touch Phase 1 files)
- Core runtime workflow, genuine events, stale rejection, unauthorized
  blocked, verified responses, accurate incidents: code done, **laptop**
  for live proof
- Dashboard reflects actual backend state: done (honest labels for
  live/historical/test/unknown)
- Supply chain works: done (signing workflow owner-run)
- K8s policies tested: done (static), live denied/permitted: **laptop**
- Audit integrity: done
- AI advisory-only: done
- Local mode independent: done
- Hybrid AWS verified: **owner** (spec allows; wrapper ships disabled)
- Repeatable simulations: done (attack lab)
- Actual measurements: done offline; live: **laptop**
- Tests pass: done (CI green on every stage; parked image tests
  documented)
- Docs reflect reality: this file + runbook

## Remaining gaps (explicit, not hidden)
1. Investigation lifecycle management + notes (C)
2. Dashboard search/filter UI, notification panel (Layer 8)
3. Central policy file format (F)
4. Composite risk score (J); cross-time trend engine (Layer 6/K)
5. SLSA attestation; user-editable gate config (Layer 1)
6. Live Kind proof of the full chain (owner machine, LAPTOP_RUNBOOK.md)
7. Enabling + testing RBAC before any non-loopback API exposure (I)
8. Enabling notifications/AWS sync/signing with owner credentials
   (H, Layer 7, Layer 1)
