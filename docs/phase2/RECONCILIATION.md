# Evidence storage and interrupted processing

The data directory belongs outside the untrusted workload. Its local filesystem
must have operator-only access controls and adequate disk space. Never put raw
security evidence in a PR, screenshot or external service without reviewing it.

## Bounds and retention

JSONL records are at most 256KiB including the encoded newline. Each log is capped
at 16MiB. Reads are byte-bounded, including files with no newline; writes exceeding
the cap fail before writing their record. A corrupt or oversized log is not an
empty log. The authenticated API returns storage unavailable, not zero alerts.
Audit verification refuses oversized/corrupt evidence rather than marking it valid.

API views and exports use the latest 1000 retained records per log; some list views
show the latest 200. All responses label the base window in X-SCS-Record-Window.
JSON export is not a full archival backup. Original files remain in the local data
directory. Audit chain verification reads the whole bounded audit log, not its last
1000 records. No automatic retention deletion or rotation is installed.

When near capacity, stop the collector cleanly, preserve the whole data directory
securely with independent hashes and the audit head, verify the backup and plan a
new evidence epoch deliberately. Do not delete individual lines, move an active
SQLite database without its journal state, clear claims, remove active locks or
truncate an audit tail to make the warning disappear. No automated archival/reset
command is supplied. Operators must retain historical claims to prevent replay.
If storage fails after cluster effects, do not automatically retry.

## Read-only reconciliation

```powershell
python -m phase2.reconcile --data-dir .\data\phase2
```

Authenticated analysts/admins can also GET `/api/v2/reconciliation`. Neither path
contacts Kubernetes, sends notifications, resets state, unlocks writers, modifies
claims, retries incidents or creates a missing data directory/database.

The report inspects the latest 1000 claims in each of two separate scopes:
`intake/claims.sqlite3` and `claims.sqlite3` (enforcement). It discloses an incomplete
window and checks the bounded event/incident/audit logs for referenced evidence.
Missing/corrupt logs and disagreement between a completed claim and incident/audit
result require review. No claims means insufficient evidence, not a clean system.

A `processing` claim may belong to a currently running worker OR an interrupted
worker. The report cannot distinguish them and must not be used as permission to
retry or remove the claim. An enforcement claim finishes only after both incident
and final audit persistence. A crash can still leave partial writes; there is no
atomic transaction spanning JSONL, audit, SQLite and Kubernetes.

## Operator investigation

1. Keep live enforcement disabled. Determine whether the worker is still active.
2. Preserve evidence/claim files and current audit head. Do not clear a claim.
3. Read the matching event, response steps and audit entry by event ID. Check whether
   the final result is missing or disagrees. Reconciliation has no side effects.
4. Using the verified explicit context, inspect only the allowlisted workload's
   UID, replica count, template, ready pod UID and actual health/security controls.
   A retained `response_complete` record alone does not prove current cluster state.
5. If restoration is necessary, review the exact desired pinned spec and approve
   one scoped operation. Do not replay historical alert files through either worker.
6. Record the actual observations and manual recovery separately. The milestone
   intentionally provides no claim-reset/retry endpoint or inferred success state.

Test evidence includes fake-cluster and injected persistence failures only. This
procedure still needs a genuine controlled laptop validation before enforcement.
