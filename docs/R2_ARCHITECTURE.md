# R2 Evidence Mirror — Architecture

## Position in the system

The mirror is an **additive, optional layer** around Module 6 (Local Evidence
Archive). It does not replace any module, manifest, or local file.

```
┌──────────────────────────── host ────────────────────────────┐
│  Falco detector ─► alert-log.jsonl                           │
│  Response       ─► incident-log.jsonl                        │
│  AI analysis    ─► analysis-log.jsonl + docs/reports         │
│  Scanners       ─► security/reports/*.json                   │
│  Audit chain    ─► monitoring/audit/audit-log.jsonl          │
│                                                              │
│  r2_archive.evidence  ── strict allow-list + screening       │
│  r2_archive.integrity ── stable snapshot + SHA-256            │
│  r2_archive.sync      ── upload/verify/retry/offline          │
│  r2_archive.ledger    ── SQLite: objects, runs, state         │
│  r2_archive.scheduler ── one host process, advisory lock      │
│  app/api.py           ── /api/r2/* (read APIs + auth)        │
│  website/             ── read-only R2 panel                   │
└───────────────────────────────┬──────────────────────────────┘
                                │ HTTPS / S3 API (host only)
                                ▼
                 Cloudflare R2 (private bucket, region auto)
```

The Kubernetes pod is deliberately **not** in this path. Its egress is
default-deny and its root filesystem is read-only; mirroring from inside the
pod would require weakening those controls. The host Flask process serves the
status APIs and the host scheduler performs all uploads.

## Package layout

| Module | Responsibility |
|---|---|
| `r2_archive/config.py` | Environment/file loading, validation, redaction |
| `r2_archive/client.py` | MinIO S3 client, TLS, error mapping, pagination |
| `r2_archive/integrity.py` | SHA-256, stable snapshots, JSONL boundary trimming |
| `r2_archive/evidence.py` | Category allow-list, tracked/sensitive/binary exclusion |
| `r2_archive/ledger.py` | SQLite objects/runs/state, atomic dedupe |
| `r2_archive/sync.py` | Sync engine, retry/backoff, verify, offline handling |
| `r2_archive/locking.py` | Cross-platform advisory lock and PID helpers |
| `r2_archive/scheduler.py` | Host scheduler, heartbeat, graceful shutdown |
| `r2_archive/status.py` | Status/statistics/inventory for CLI and API |
| `r2_archive/cli.py` | Operator CLI (`python -m r2_archive`) |

## Data model

### Object key

```
<SCS_R2_PREFIX>/<category>/<sha256>.<ext>
```

Example:
`secure-container-sandbox/evidence/alerts/3f2c…9a.jsonl`

Content addressing makes sync idempotent: the same bytes always map to the
same key, and changed content creates a new key instead of overwriting
history. The SQLite ledger is unique on `(bucket, key)`, so duplicate
prevention is atomic even across processes.

### SQLite ledger

- `objects` — one row per `(bucket, key)` with SHA-256, size, category,
  local relpath, status (`pending`/`uploaded`/`failed`), attempts, last
  error, ETag, timestamps.
- `runs` — one row per synchronization cycle with mode, status, counts,
  bytes, and a small JSON detail (error codes and exclusion counts only).
- `state` — key/value heartbeat and last-known state used by status.

WAL mode and `BEGIN IMMEDIATE` serialise concurrent writers. No function
deletes evidence rows or local files.

## Synchronization flow

1. Load and validate configuration (no network if disabled/unconfigured).
2. Acquire the host worker lock; refuse a second worker.
3. Probe the bucket with a short listing request.
4. Discover allow-listed evidence; apply tracked/sensitive/size filters.
5. For each candidate, take a stable snapshot and compute SHA-256.
6. If the ledger already has a verified row, skip.
7. If the remote object already matches SHA-256 and size, record it as
   verified instead of re-uploading.
8. Otherwise upload, then `stat` the object and verify size + SHA-256.
9. Persist the outcome; retry transient failures with capped backoff.
10. Record the run, update heartbeat/state, and release the lock.

`retry` reprocesses pending/failed ledger rows. `verify` re-checks existing
objects; with `SCS_R2_FULL_VERIFY=1` it also re-downloads and hashes the
content. `--dry-run` reports `would_upload` without changing the ledger or
the bucket.

## Scheduler

The scheduler is a single Python process, not a service manager and not a
Flask background thread. It uses:

- `monitoring/r2/scheduler.lock` — advisory lock (one worker per host).
- `monitoring/r2/scheduler.pid` — PID for the start/stop scripts.
- `monitoring/r2/scheduler.json` — heartbeat (`state`, interval, last/next
  run, last counts, last sanitized error code).
- `monitoring/r2/scheduler.out.log` / `.err.log` — stdout/stderr.

`SIGINT`/`SIGTERM` and a `scheduler.stop` request finish the current cycle,
write `stopped`, remove the PID file, remove the stop request, and release
the lock. The Windows and Git Bash wrappers verify the process command line
before requesting graceful stop; they do not force-kill.

## Failure behaviour

| Condition | Behaviour |
|---|---|
| Disabled (`SCS_R2_ENABLED=0`) | No network, state `disabled` |
| Missing/invalid config | No network, state `unconfigured`, problems reported |
| DNS/TLS/timeout | State `offline`, local evidence untouched, run recorded |
| Transient S3 5xx/throttle | Capped exponential-backoff retry |
| Auth/permission error | Terminal failure, sanitized error code |
| Integrity mismatch | Object not recorded as verified; failure visible |
| Local file missing during retry | Failure retained; row not deleted |
| Second worker | State `busy`/`already_running`; no duplicate uploads |
| Stop requested | Current cycle ends; state `stopped` |

## Non-goals and boundaries

- No AWS account, SDK, IAM, CloudWatch, or AWS CLI.
- No Kubernetes manifest or NetworkPolicy change.
- No deletion of local evidence or automatic remote deletion.
- No cloud credentials in the frontend, API responses, or logs.
- No claim that the pod can reach R2.
