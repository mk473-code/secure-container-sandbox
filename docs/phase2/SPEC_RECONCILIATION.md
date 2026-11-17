# Specification reconciliation

Status at this milestone: substantial local implementation, not final acceptance.
"Implemented" means code and local tests exist. It does not mean the feature has
been exercised on Windows, a live cluster, a registry or AWS.

## Core workflow and preservation

- Existing modules, APIs, dashboard identity and source remain. Integration fixes
  address refresh readiness, honest status, scanner timeouts and Phase 2 routing.
- Fresh-input worker, normalization, timestamps, severity policy, stable IDs,
  redaction, duplicate claims and contextual ATT&CK labels are implemented.
- Explicit-context response verifies ownership UIDs, allowlist, controls and pinned
  image, serializes namespace responses and uses conditional scaling. Recovery
  verifies template stability, fresh pod identity, actual pod controls and health.
- Exact full-container-ID read-only enrichment is implemented/tested; actual Falco
  output compatibility and genuine recovery remain unverified.
- The Phase 1 responder preserves historical APIs and dry-run output, but live
  enforcement is now unconditionally disabled with a recorded migration result.
  Its low-level kubectl boundary is retired too. The old replay demo exits before
  any cluster or attack command, even with its historical dry-run argument.
- A crash between JSONL, audit and SQLite writes can leave partial evidence. Claims
  prevent automatic response replay; reconciliation, not retry, is required.

## Eight layers

| Requested layer | Current result | Meaningful gaps |
|---|---|---|
| Development / supply chain | Trivy source, dependency/secret/misconfiguration/image/CycloneDX adapters; policy verdicts; Dockerfile heuristic; Cosign verify function | Real tool runs, semantic SAST, image signing, provenance generation, registry verification and reproducible release pipeline |
| Container security | Deployment/actual-pod hardening checks, retained configuration, image policy | Actual Docker image/runtime audit, resource monitoring, measured filesystem/capability enforcement |
| Kubernetes security | Static object/RBAC/exposure audit and opt-in isolated-worker NetworkPolicy | Admission policy implementation, unauthorized-deployment watch, CNI packet probes, cluster-wide contextual posture |
| Runtime detection | Existing Falco rules retained; normalized fresh worker and dedup | New kernel detections for privilege/network/config changes, verified live collector integration and additional output-field support |
| Incident response | Opt-in deterministic fail-closed engine, timeout/failure evidence, recovery checks | Real scope-limited response test, operator rollback tooling, crash reconciliation and retired responder operational migration |
| Investigation intelligence | Event/incident evidence, notes/lifecycle, JSON/CSV/PDF, deterministic advisory, coverage labels, IOC import/match | Rich timelines/correlation UI, collector-populated IP/hash evidence, SBOM relationship analysis, freshness-aware coverage, periodic reports |
| Hybrid cloud | Existing S3/CloudWatch code retained; optional explicit health/archive with confirmation/retry | Verified AWS operation, authenticated sync status persistence, scheduling, integration of new audit archives with CloudWatch |
| Operations dashboard | Original seven cards and authenticated investigation, filters, evidence, honest status, refresh, exports | Full supply-chain/SBOM/posture drill-down, security settings, notifications, resource/latency/trend views |

## Advanced requests

- Audit hash chain and independent-head verification are implemented. Not immutable
  storage. No remote checkpoint anchor or retention policy is installed.
- IOC imports are structured and attributed by the operator. Feed authenticity and
  event IP/hash enrichment are not implemented. No external feeds run by default.
- Configuration backup/hash verification/staged restore work locally. They do not
  back up runtime evidence or perform a cluster rollback.
- Admin/analyst bearer access, nonpersistent browser tokens, bounds and process-local
  limits work. Individual users, production sessions, SSO and legacy API auth do not.
- Risk is explainable and empty evidence is unscored. It is not a full scoring model
  for all requested workload-importance and live-state inputs. Latest identified
  retained vulnerability/posture evidence now contributes, without double-counting
  repeated scans or treating a later scanner error as a clean result.
- Analytics cover available severities/counts/results/durations. Genuine detection,
  recovery, false-positive/negative and resource metrics are absent. No inferred
  timestamps or made-up accuracy are substituted.
- Multiple namespaces can be explicitly allowlisted. Multiple workloads in one
  namespace remain rejected as ambiguous. No scope expansion is automatic.
- Disabled-by-default local notification planning/outbox is implemented and tested.
  External transport, recipient configuration, retries and delivery receipts are
  not implemented. Actual disclosure still needs operator-approved recipients,
  destinations and content; local queue presence is not delivery.
- Policy simulations are synthetic and temporary. No real attack evidence exists.
  Windows scripts have not run on Windows. Linux local tests do not prove that.

## Next engineering priority

1. Validate the retired responder migration on the laptop; use only Phase 2 for
   deliberate live response. Historical live/demo behavior is intentionally blocked.
2. Bounded storage and read-only interrupted-incident reconciliation are now implemented
   and tested. Atomic multi-resource writes, automatic safe archival/rotation and
   operator-approved recovery remain separate work.
3. Add trusted collector metadata and multi-source intelligence integration, keeping
   missing evidence a rejection, never a guessed workload identity.
4. Add notifications only after the core workflow is demonstrated, with disabled
   transports by default and no credentials or destination secrets in source.
5. Add richer views and policy/signing tooling only with real source evidence/tests.

These are engineering gaps, not all infrastructure blockers. The live acceptance
checklist remains necessary alongside them. No final technical report should state
that every requested feature is complete.

## Smallest first laptop check

From the user's existing project folder, these commands inspect local state only:

```powershell
git status --short
kubectl config current-context
```

Do not reset, stash, checkout over changes, recreate the cluster or run parked image
tests. Review the working-tree output before fetching/checking out the PR. Once the
PR branch is safely available, the explicit-context read-only preflight is:

```powershell
.\scripts\phase2-preflight.ps1 -Context 'THE_EXISTING_CONTEXT_YOU_VERIFIED'
```

It issues only bounded cluster reads, not setup, scans, attacks or scaling. Context
names and pod/node summaries are enough for the next review. Do not share kubeconfig,
passwords, environment files or token values. Keep enforcement disabled throughout.
