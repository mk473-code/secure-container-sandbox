# Cloudflare R2 Evidence Mirror — Operator Guide

The Secure Container Sandbox stores all security evidence **locally first**.
Cloudflare R2 is an **optional, host-side mirror** of that evidence. It is
inert until an operator configures credentials, and it never deletes, moves,
or rewrites local evidence.

- Bucket: `secure-container-evidence` (private)
- Region: `auto`
- API token name: `secure-container-sandbox` (Object Read & Write)
- Endpoint: the **account-level** S3 endpoint, with no bucket path:
  `https://<32-hex-account-id>.r2.cloudflarestorage.com`
- SDK: MinIO Python SDK `minio==7.2.20` (S3-compatible; no AWS SDK/account)

> Live Cloudflare R2 connectivity is **verified** in this environment:
> connection `online`, real synthetic upload, remote listing, real download,
> SHA-256 equality, and content-addressed duplicate prevention all succeeded.
> No project evidence was uploaded for this check. No credentials were
> invented, printed, or committed. The Windows Task Scheduler persistence
> test passed with six recurring cycles over ~6.5 minutes. The scheduler was
> then explicitly stopped by the operator command.

---

## 1. Why host-side only

The Kubernetes namespace is default-deny for egress and the workload
filesystem is read-only. Mirroring from inside the restricted pod would
require weakening the NetworkPolicy and container security context. The
mirror therefore runs on the **host** next to the evidence producers:

```
Falco / response / AI / scanners
        │  write append-only evidence
        ▼
local filesystem (authoritative)
        │  read-only snapshots (SHA-256)
        ▼
r2_archive sync engine ──► SQLite ledger ──► Cloudflare R2 (private)
        ▲
        └── host scheduler (PowerShell / Git Bash)
```

The dashboard reads `/api/r2/*` from the host Flask process. The dashboard
never holds a credential and never talks to Cloudflare directly. The pod
itself does not and cannot reach R2.

---

## 2. Prerequisites

- Python 3.10+ on the host (the project is validated on Python 3.10.11).
- `minio==7.2.20` installed from `requirements.txt`.
- Outbound HTTPS access from the host to `*.r2.cloudflarestorage.com`.
- The existing private bucket and Object Read & Write token.

```bash
python -m pip install -r requirements.txt
```

---

## 3. Secure credential entry

Never put real credentials in a tracked file, shell history, chat, issue, or
log. Use one of the interactive scripts. They write
`monitoring/r2/r2.env`, which is gitignored and restricted to the current
user.

### Windows PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File scripts/r2-configure.ps1
```

### Git Bash / Linux

```bash
./scripts/r2-configure.sh
```

The secret prompt is hidden. Only the endpoint, bucket, and region are
echoed back; neither the Access Key ID nor the Secret Access Key is echoed.
The sanitized template is `monitoring/r2/r2.env.example` — it contains no
real values.

### Environment-variable alternative

Process environment variables take precedence over the file. This is useful
for CI or a temporary shell:

```bash
export R2_ENDPOINT="https://<account-id>.r2.cloudflarestorage.com"
export R2_ACCESS_KEY_ID="<access-key-id>"
export R2_SECRET_ACCESS_KEY="<secret-access-key>"
export R2_BUCKET="secure-container-evidence"
export R2_REGION="auto"
```

Do not paste these values into a tracked file or a chat message.

### Precedence and safety

1. Process environment (`R2_*` / `SCS_R2_*`).
2. `monitoring/r2/r2.env` (gitignored; chmod 600 / user-only ACL).

The loader refuses endpoints that are not HTTPS, that contain a bucket path,
or that are not `*.r2.cloudflarestorage.com` unless the operator explicitly
opts into a custom endpoint. Credentials are never returned by the API,
written to the ledger, or included in exception text.

---

## 4. Configuration reference

All settings are optional except the credentials and endpoint. Environment
variables use the `SCS_R2_*` prefix; the same names may appear in
`monitoring/r2/r2.env`.

| Variable | Default | Meaning |
|---|---|---|
| `R2_ENDPOINT` | derived from `R2_ACCOUNT_ID` | Account-level S3 endpoint |
| `R2_ACCESS_KEY_ID` | — | R2 token Access Key ID |
| `R2_SECRET_ACCESS_KEY` | — | R2 token Secret Access Key |
| `R2_BUCKET` | `secure-container-evidence` | Private bucket |
| `R2_REGION` | `auto` | R2 region |
| `SCS_R2_ENABLED` | `1` | `0` makes the integration inert |
| `SCS_R2_PREFIX` | `secure-container-sandbox/evidence` | Object key prefix |
| `SCS_R2_INTERVAL_SECONDS` | `60` | Scheduler interval (min 5) |
| `SCS_R2_MAX_FILE_BYTES` | `52428800` (50 MiB) | Per-file upload cap |
| `SCS_R2_MAX_ATTEMPTS` | `3` | Retry attempts per upload |
| `SCS_R2_TIMEOUT_SECONDS` | `15` | Connect/read timeout |
| `SCS_R2_BATCH_LIMIT` | `200` | Objects processed per cycle |
| `SCS_R2_PROBE_CACHE_SECONDS` | `30` | Connection-status cache |
| `SCS_R2_CATEGORIES` | all | Comma allow-list of categories |
| `SCS_R2_EXCLUDE_CATEGORIES` | none | Comma deny-list |
| `SCS_R2_INCLUDE_TRACKED` | none | Categories (or `*`) whose Git-tracked files may be mirrored |
| `SCS_R2_SENSITIVE_SCAN` | `1` | Refuse credential-shaped content |
| `SCS_R2_DOWNLOAD_REMOTE` | `0` | Allow downloads of keys not in the ledger |
| `SCS_R2_FULL_VERIFY` | `0` | Re-download and hash during `verify` |
| `SCS_R2_RETENTION_DAYS` | `0` | Informational only; nothing is auto-deleted |
| `SCS_R2_STATE_DIR` | `monitoring/r2` | Ledger, lock, scheduler state |
| `SCS_R2_ALLOW_CUSTOM_ENDPOINT` | `0` | Test-only custom endpoint |
| `SCS_R2_ALLOW_INSECURE_ENDPOINT` | `0` | Test-only HTTP endpoint |

---

## 5. Evidence categories (strict allow-list)

Only these paths are ever considered. Source code, `.env` files, credentials,
and arbitrary project files are never candidates.

| Category | Paths |
|---|---|
| `alerts` | `monitoring/alerts/alert-log.jsonl` |
| `incidents` | `monitoring/incidents/incident-log.jsonl` |
| `ai_analysis` | `monitoring/analysis/analysis-log.jsonl`, `monitoring/analysis/*.json` |
| `vulnerability_reports` | `security/reports/vulnerability-report.json` |
| `supply_chain` | SBOM, dependency scan, secret scan, image integrity/signing, k8s policy reports |
| `audit` | `monitoring/audit/audit-log.jsonl` |
| `assessments` | `docs/reports/*.md` |
| `investigations` | `monitoring/cases/*.json` |
| `threat_intel` | `monitoring/threatintel/matches.jsonl` |

Additional protection:

- Git-tracked evidence is **excluded by default** (for example
  `monitoring/audit/audit-log.jsonl` and `docs/reports/*.md`). Opt in a
  specific category only after reviewing it:
  `SCS_R2_INCLUDE_TRACKED=audit`.
- Files whose content looks like a private key, cloud key, JWT, bearer
  token, or credential assignment are excluded and reported by label only.
- Binary files, symlinks, unreadable files, and files above the size cap are
  excluded.
- Local files are opened read-only. JSONL snapshots are trimmed to the last
  complete record so a partially appended event is never uploaded.

---

## 6. Commands

Run from the repository root with the project Python.

```bash
# Redacted configuration (safe to paste into a report)
python -m r2_archive config

# Ledger/scheduler/status; --probe performs a live connection check
python -m r2_archive status
python -m r2_archive status --probe
python -m r2_archive status --probe --inventory --limit 50

# Upload new/changed evidence (idempotent, content-addressed)
python -m r2_archive sync --mode full
python -m r2_archive sync --mode retry
python -m r2_archive sync --mode verify
python -m r2_archive sync --mode full --dry-run

# Inventory
python -m r2_archive list                 # SQLite ledger
python -m r2_archive list --remote        # real R2 listing (paginated)

# Verified download (ledger-known keys by default)
python -m r2_archive download --key "<key>" --out "./restored-evidence.jsonl"

# Real, non-destructive R2 smoke test with synthetic content
python -m r2_archive smoke
python -m r2_archive smoke --cleanup
```

### Scheduler control

Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 start
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 status
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 health
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 restart
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 stop
```

Git Bash / Linux:

```bash
./scripts/r2-sync.sh start
./scripts/r2-sync.sh status
./scripts/r2-sync.sh health
./scripts/r2-sync.sh restart
./scripts/r2-sync.sh stop
```

### Windows persistence model (verified)

On Windows, `start` creates an **explicit, current-user Windows Task Scheduler
task** named `SecureContainerSandbox_R2Sync` with a one-minute repetition and
a 60-second synchronization interval. This is not a boot/login trigger, does
not require administrator privileges, and is removed by an explicit `stop`.
The task invokes `scripts/r2-task-tick.ps1` using absolute executable and
working-directory paths; no credential is passed in process arguments. Each
tick is short-lived, runs at most one synchronization cycle, and is protected
by the advisory lock. The Task Scheduler task, not a console-attached child
process, provides persistence after OpenCode or the launching terminal is
closed. A fresh heartbeat plus the task state proves liveness; stale-worker
detection uses heartbeat age. A failed or terminated tick cannot stop future
ticks: the next scheduled tick performs recovery automatically.

`start` is idempotent (duplicate prevention). `status` reports
`scheduler_mode=windows_task`, task state, heartbeat freshness, last/next
synchronization and execution results. `stop` writes `scheduler.stop`, ends
and unregisters the task, writes a `stopped` heartbeat and removes PID/stop
state. No force-kill is used by the operator scripts.

### POSIX model

On Linux/Git Bash, `start` uses `nohup`, `setsid` where available, closed
stdin and `disown`; PID identity is verified with `/proc`/`ps`, command line
and start token. `SIGINT`/`SIGTERM` and `scheduler.stop` finish the current
cycle, persist `stopped`, remove PID/stop state and release the lock.

### Lifecycle logging

`monitoring/r2/scheduler-lifecycle.log` records timestamped
`scheduler_starting`, `scheduler_started`, `task_tick_start`,
`sync_cycle_start`, `sync_cycle_finished`, `task_tick_finished`,
`shutdown_signal`, `stop_file_requested`, `unexpected_exception` and
`scheduler_stopped` events. Logs contain no credentials.

---

## 7. Integrity, retries, and offline behaviour

- **Content addressing:** object keys are
  `<prefix>/<category>/<sha256>.<ext>`. The SQLite ledger is unique on
  `(bucket, key)`, so duplicate prevention is atomic across processes.
- **Upload verification:** after every upload the object is `stat`-ed and
  its size and `x-amz-meta-sha256` metadata are compared to the snapshot.
- **Download verification:** the SHA-256 is checked against the ledger (or
  remote metadata when explicitly allowed) before the file is written.
- **Retries:** only transient failures are retried, with capped exponential
  backoff (1s, 2s, 4s … capped at 8s, with jitter). Authentication and
  permission errors are terminal.
- **Offline fallback:** if the connection probe fails, the run is recorded
  as `offline`; local evidence is untouched and nothing is fabricated. The
  next scheduled cycle retries automatically when connectivity returns.
- **Concurrency:** one worker at a time via `monitoring/r2/r2-sync.lock`;
  SQLite uses WAL and `BEGIN IMMEDIATE`.
- **Graceful shutdown:** the scheduler finishes the current cycle and
  persists its state before exiting.

---

## 8. API endpoints

The dashboard only calls the open read-only status endpoints. Inventory and
downloads are token-protected because they expose evidence.

| Method | Endpoint | Auth | Purpose |
|---|---|---|---|
| GET | `/api/r2/status` | open | Full status, metrics, categories, scheduler |
| GET | `/api/r2/health` | open | Connection health (live probe) |
| GET | `/api/r2/stats` | open | Metrics subset |
| GET | `/api/r2/objects` | Bearer | Ledger inventory; `?source=remote` lists R2 with pagination |
| GET | `/api/r2/pending` | Bearer | Pending and failed uploads |
| GET | `/api/r2/download?key=...` | Bearer | SHA-256 verified download |
| POST | `/api/r2/sync` | Bearer | Manual `full`/`retry`/`verify` synchronization |

Authentication uses `SCS_ADMIN_TOKEN` and `Authorization: Bearer <token>`.
The token is never embedded in the frontend. `POST /api/r2/sync` and the
protected GETs are rate-limited; downloads consume the write budget.

---

## 9. Dashboard

The **Cloudflare R2 Mirror** panel under *Local Evidence Archive* shows only
values returned by the host API:

- cloud connection state and latency
- local storage being authoritative
- automatic synchronization running/stopped and interval
- last successful and next scheduled synchronization
- uploaded, pending, failed, and verified object counts
- total uploaded bytes
- evidence categories with object counts
- remote-inventory availability (authenticated API/CLI only)
- offline-fallback state

When the integration is disabled, unconfigured, offline, or the backend is
unreachable, the panel says so. It never shows fabricated success values and
never claims the Kubernetes pod can reach R2.

---

## 10. Live validation sequence

Connectivity and synthetic smoke validation succeeded in this environment.
The sequence remains useful for independent verification. Do **not** upload
sensitive evidence; the smoke command uses deterministic synthetic content
only. Run in order.

```bash
# 1. Enter credentials locally (hidden prompt; writes gitignored r2.env)
./scripts/r2-configure.sh            # Git Bash
# powershell -ExecutionPolicy Bypass -File scripts/r2-configure.ps1

# 2. Verify the redacted configuration
python -m r2_archive config

# 3. Authenticate and check the real bucket/endpoint
python -m r2_archive status --probe

# 4. Real upload/listing/download/dedupe/integrity smoke test
python -m r2_archive smoke

# 5. Upload allow-listed local evidence
python -m r2_archive sync --mode full
python -m r2_archive list --remote --limit 50

# 6. Download one object and verify SHA-256 equality
python -m r2_archive download --key "<key-from-list>" --out "./r2-download-check.jsonl"

# 7. Confirm duplicate prevention: rerun and observe skipped, not re-uploaded
python -m r2_archive sync --mode full
python -m r2_archive status

# 8. Start the automatic scheduler and confirm real status
./scripts/r2-sync.sh start
./scripts/r2-sync.sh status
./scripts/r2-sync.sh health

# 9. Confirm the dashboard shows the same values
#    Open http://127.0.0.1:5000/dashboard and click Refresh.
```

Expected smoke result: `connection.ok=true`, `listed=true`,
`sha256_match=true`, `duplicate_prevented` reported on a rerun, and the
object visible in the real bucket under
`secure-container-sandbox/evidence/_smoke/`.

If any step fails, stop and report the sanitized error code. Do not paste
credentials or pre-signed URLs.

---

## 11. Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| `credentials_missing` | No token configured | Run the configure script |
| `endpoint_not_cloudflare_r2` | Wrong host or bucket-scoped URL | Use `https://<account-id>.r2.cloudflarestorage.com` |
| `endpoint_has_bucket_path` | Bucket suffix included | Remove the bucket path |
| `endpoint_not_https` | `http://` endpoint | Use HTTPS |
| `AccessDenied` | Token lacks Object Read & Write | Check the Cloudflare token permission |
| `InvalidArgument` / `Credential access key has length N, should be 32` | `R2_ACCESS_KEY_ID` is not the 32-character R2 S3 Access Key ID (e.g. a Cloudflare API `Token value`, account ID, or endpoint was entered instead) | Use the `Access Key ID` shown when creating/rotating the R2 S3 API token; keep `R2_SECRET_ACCESS_KEY` separate; do not print or commit values |
| `NoSuchBucket` | Bucket name/account mismatch | Verify bucket and endpoint |
| `network_error` | Host offline/DNS/proxy | Check connectivity; the next cycle retries |
| `already_running` | A scheduler holds the lock | Use `status`, then `stop`/`restart` |
| `sync_in_progress` | A manual sync overlaps the scheduler | Wait for the current cycle |
| `integrity_mismatch` | Upload/download hash differs | Do not use the object; retry and investigate |

State and logs live under `monitoring/r2/` (`r2-ledger.sqlite3`, locks,
`scheduler.json`, `logs/`). They are gitignored.

---

## 12. Status summary

| Area | Status |
|---|---|
| Configuration, secure entry, validation | Implemented and unit-tested |
| Host SDK connectivity code (MinIO) | Implemented and unit-tested with a fake S3 client |
| Upload/download/listing/integrity/dedupe | Implemented and unit-tested |
| Retry, offline fallback, concurrency, scheduler | Implemented and unit-tested |
| API auth, rate limiting, redaction, path/SSRF protection | Implemented and unit-tested |
| Dashboard panel (real API values only) | Implemented and static/offline-tested |
| Real Cloudflare R2 authentication/upload/download | **Live verified** with synthetic content |
| Remote listing / pagination | **Live verified** |
| SHA-256 equality on real downloaded bytes | **Live verified** |
| Content-addressed duplicate prevention | **Live verified** on repeated deterministic synthetic smoke |
| Live scheduler against the real bucket | **Windows Task Scheduler persistence verified** with six recurring cycles; explicitly stopped afterward |
