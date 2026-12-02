# Phase 2 Final Implementation Checklist

This is a persistent working checklist. It is updated as tasks are completed and verified. Nothing is committed or pushed without operator approval.

Status values: `verified`, `implemented-unverified`, `partial`, `blocked`, `not-implemented`.

## 0. Repository audit
- [x] Verify root/branch/HEAD/uncommitted changes — `C:/Final Year Project`, `fix/falco-sensor-health`, `b954898`, 50 changed paths.
- [x] Inventory Python/frontend/scripts/docs/tests — see final report.
- [x] Preserve nested `Final Year Project - Phase2` — untouched.
- [x] Preserve existing local evidence and cloud objects — no deletions.

## 1. Scheduler reliability
- [x] Confirm root cause: console-attached child process cleanup/job termination; detached children and `cmd /c` helpers were killed, and Task Scheduler created via `schtasks` with battery conditions did not tick. `Register-ScheduledTask` with battery-safe settings runs reliably.
- [x] Implement Windows-native persistent scheduling via explicit current-user Task Scheduler task.
- [x] Preserve 60-second interval.
- [x] Add absolute paths, no credentials in arguments.
- [x] Add duplicate-worker and overlap prevention.
- [x] Add lifecycle logging, heartbeat, stale-worker detection.
- [x] Add start/stop/restart/status/health and recovery.
- [x] Run >=5 minute live test with >=5 cycles (tick_count 3 -> 9, six recurring cycles).
- [x] Verify terminal closure independence through Task Scheduler ticks after launching shell exited.
- [x] Verify graceful stop, duplicate start and restart.

## 2. R2 evidence integration
- [x] R2 auth/upload/download/listing/integrity/duplicate prevention working.
- [x] Restrictive Windows ACL on `monitoring/r2/r2.env`.
- [x] Add `monitoring/cases/*.json` evidence generation (7 real records persisted).
- [x] Add `monitoring/threatintel/matches.jsonl` evidence generation (implemented-unverified live: no trusted indicators available).
- [x] Reconcile nine vs eight object count discrepancy without deletion (current ledger and remote evidence both 10; 3 smoke objects excluded).
- [x] Complete privacy review before unattended real-data sync (`docs/PHASE2_EVIDENCE_PRIVACY.md`).
- [x] Verify POSIX permissions in templates/scripts (`umask 077`, `chmod 600`).

## 3. Existing security modules
- [x] Audit Phase 1 modules and tests.
- [x] Preserve/verify container, Trivy, k8s, Falco, response, SBOM, supply chain, audit, AI.

## 4. Twelve enhancements
- [x] 5.1 Container risk scoring — implemented and tested.
- [x] 5.2 Attack correlation — implemented and tested.
- [x] 5.3 MITRE ATT&CK mapping — implemented and tested.
- [x] 5.4 Automated quarantine/recovery — existing response verified; read-only API plan/dry-run guidance added; live controlled quarantine not executed (no authorized test workload).
- [x] 5.5 CIS Kubernetes compliance subset — implemented and tested.
- [x] 5.6 RBAC/auth — implemented and tested.
- [x] 5.7 Notifications — implemented and tested; external channels unavailable.
- [x] 5.8 Incident timeline — implemented and tested.
- [x] 5.9 Downloadable reports — JSON + valid PDF implemented and tested.
- [x] 5.10 File integrity monitoring — implemented and tested.
- [x] 5.11 Security posture dashboard — implemented and static-tested.
- [x] 5.12 Evidence recovery — implemented and tested at API layer; live R2 recovery not executed.

## 5. AI analyst
- [x] Audit existing AI module.
- [x] Harden prompt injection and fact/interpretation separation.
- [x] Verify deterministic fallback.

## 6. Phase 2 website
- [x] Preserve original `website/`.
- [x] Create `website-phase2/` with public/user/admin pages.
- [x] Wire actions to real APIs.
- [x] Frontend static tests pass.

## 7. Testing and validation
- [x] Full regression suite: 315 run, 311 passed, 2 failed, 2 skipped.
- [x] R2 suite: 91 passed.
- [x] Auth/RBAC/API/enhancement/evidence tests pass.
- [x] Frontend tests (Phase 1, offline, Phase 2) pass.
- [x] Compilation and syntax checks pass.
- [x] Docker/Kubernetes unavailable; manifests parsed offline with `scripts/validate_manifests.py`.

## 8. Documentation and final report
- [x] Technical docs updated.
- [x] Final implementation report created.
- [x] Final git status captured.

## Current blockers
- Docker daemon and Kubernetes API unavailable; no live container/deploy validation.
- No browser connected; frontend validation static only.
- Threat-intel indicators unavailable; evidence category accurately reports unavailable.
- Live authorized quarantine/recovery and R2 evidence recovery not executed.
- Scheduler is intentionally stopped after verified persistence test.
