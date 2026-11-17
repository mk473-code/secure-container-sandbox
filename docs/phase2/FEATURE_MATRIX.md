# Phase 2 feature evidence matrix

| Area | Implemented in this milestone | Boundary / unverified work |
|---|---|---|
| Preservation | Additive package, legacy tests/APIs/cards retained, recovery snapshot and patch | Local recovery snapshot has no original Git history; remote Phase 2 branch and draft PR preserve the original main history |
| Runtime events | Normalize, validate rule/severity/time/namespace/pod, redaction, stable IDs, fresh-input worker, persistent dedup | Read-only exact full-container-ID UID enrichment implemented; real Falco metadata unverified; no new live kernel rules claimed |
| Response | Explicit context, allowlist, pod/owner UID checks, digest requirement, wait old pods gone, replacement UID/health/context checks, no shell, failed-action record | Tested with fake cluster only; no live rollout or hardware test |
| Incident workflow | JSONL events/incidents, query/detail/evidence, admin notes and lifecycle state | Crash-atomic event/claim/incident transaction and automatic retry intentionally not implemented |
| Audit | Hash chain, verification, separate-head support, tests for edit/tail deletion | Not WORM; tail removal needs independently retained head |
| Supply chain | Trivy source/image/SBOM adapters, secret-output suppression, fail-unavailable, Dockerfile heuristic, Cosign verify adapter | No real scan/signature executed here; signing/provenance generation not implemented |
| Kubernetes | Static policy audit, opt-in dedicated-worker NetworkPolicy, original security contexts retained | No CNI/admission install; permitted and denied probes pending |
| Investigation intelligence | Explainable runtime/retained-scan/static-posture factors, severity/results, mean measured response duration when present, conservative ATT&CK mappings | Exact-ID timelines, UTC trends, measured intake/response summaries implemented; no false accuracy/kernel detection timing claims or full SIEM |
| AI | Existing advisory Ollama layer retained; new deterministic summaries work offline | No model execution or new root-cause automation verified |
| Cloud | Existing S3/CloudWatch retained; additive configuration/health/archive functions with safe defaults and confirmation | No AWS calls/credentials/resources used; schedules disabled |
| Dashboard | Additive auth console, filter/search, honest history states, 30s visible refresh, evidence, notes, exports, responsive styling | Supply-chain/posture retained-report status and PDF exports implemented; richer investigation views and notifications remain open |
| Notifications | Disabled local rule evaluator/outbox, durable dedup, read-only inspection | No email/webhook transport, recipients or delivery; external sends always zero |
| Access | Admin/analyst bearer tokens, no token persistence, input bounds, per-token process-local limits, no-store responses | No per-user sessions/SSO; legacy reads public, so local-only deployment |
| Threat intelligence | Operator import of structured IP/SHA256, attribution, exact structured matches | No external feed, no network-indicator enrichment claimed |
| Recovery | Allowlisted config backup, manifest+external hash verification, restore to new staging folder | No automatic cluster rollback or runtime evidence backup |
| Testing lab | Repeatable synthetic safe policy scenarios plus existing demos retained | No real host/external attacks; genuine Falco/network simulations pending |
| Performance | Repeatable test-client API benchmark with conditions | Not laptop RSS/load, scan/detection accuracy or cluster latency |

The full requested maximum-feature acceptance remains open. Prefer a smaller
verified local workflow to enabling more unverified enforcement paths.

## MITRE source references

Names checked against official technique pages on 2026-11-17:
- https://attack.mitre.org/techniques/T1059/004/ (Unix Shell)
- https://attack.mitre.org/techniques/T1552/001/ (Credentials In Files)
- https://attack.mitre.org/techniques/T1105/ (Ingress Tool Transfer)
- https://attack.mitre.org/techniques/T1059/ (Command and Scripting Interpreter)

Mappings are contextual investigation suggestions, not assertions of successful
attacks. For example a package-manager action only suggests transfer in context;
it is not by itself proof of T1105 activity.
