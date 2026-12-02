# Final Phase 2 R2 Readiness Report

## 1. Executive summary

The Cloudflare R2 evidence mirror is **implemented and offline-tested**. It is
an optional, local-first, host-side mirror of allow-listed security evidence;
local files remain authoritative and are never deleted. No AWS account, SDK,
CLI, IAM, CloudWatch, or credential is introduced.

**Live Cloudflare R2 validation is pending** because no real credentials are
available in this environment. No credentials were invented, printed, or
committed. All implementation work is **uncommitted**; nothing was committed or
pushed.

## 2. Repository verification

- Target root: `C:\Final Year Project` (`git rev-parse --show-toplevel` =
  `C:/Final Year Project`)
- Branch: `fix/falco-sensor-health`
- HEAD: `b954898` (`Add final Phase 2 report and documentation deliverables`)
- Python: `3.10.11` on Windows
- Work was **not** performed inside the nested/separate
  `C:\Final Year Project\Final Year Project - Phase2` repository. It appears
  as a pre-existing untracked `Final Year Project - Phase2/` entry in
  `git status`; it was not edited.
- All pre-existing uncommitted changes were preserved. No Kubernetes manifest
  or NetworkPolicy was modified by the R2 work. No Docker container or image
  was restarted, recreated, or deleted. No local evidence was deleted.

## 3. Integration status

| Area | Status |
|---|---|
| Cloudflare R2 authentication and connectivity code | Implemented with MinIO `7.2.20`; unit-tested with a fake S3 client; **live pending** |
| Real evidence upload | Implemented; SHA-256 + size verified after upload; **live pending** |
| Real evidence download | Implemented; SHA-256 verified; ledger-known keys by default; **live pending** |
| Remote object listing and pagination | Implemented (`list_page`, `start_after`, `next_cursor`); **live pending** |
| Local-first storage | Implemented; local files opened read-only; never deleted/moved |
| Automatic synchronization | Implemented host-side scheduler, default 60s, retry/recovery, offline fallback |
| Manual synchronization | CLI `sync` + `POST /api/r2/sync` (`full`/`retry`/`verify`) |
| Persistent SQLite ledger | `monitoring/r2/r2-ledger.sqlite3`; `objects`, `runs`, `state`; WAL + `BEGIN IMMEDIATE` |
| Automatic failed-upload retries | Capped exponential backoff + jitter; terminal vs transient classification |
| SHA-256 integrity | Snapshot hash, remote metadata + size check, download re-verify, `verify` mode |
| Downloaded-content verification | SHA-256 vs ledger/remote metadata before writing; mismatch rejected |
| Content-addressed duplicate prevention | `<prefix>/<category>/<sha256>.<ext>`; unique `(bucket,key)` |
| Safe concurrent synchronization | Cross-platform advisory file lock; `busy`/`already_running`; SQLite serialization |
| Consistent evidence snapshots | Stable-read loop; source size+mtime check; JSONL trim to complete record |
| Connection health monitoring | `probe`, `/api/r2/health`, `status --probe`, cached status |
| Offline fallback | `offline`, local evidence + ledger remain; pending/failed retained; automatic recovery |
| Storage usage statistics | `stats` / `/api/r2/stats`; counts, bytes, categories, verified |
| Configurable intervals | `SCS_R2_INTERVAL_SECONDS`, default 60, min 5 |
| Configurable file-size limits | `SCS_R2_MAX_FILE_BYTES`, default 50 MiB |
| Graceful shutdown | SIGINT/SIGTERM; finish cycle; `stopped`; remove PID; release lock |
| Secure exception handling | Sanitized `R2Error`; no tracebacks; redacted URLs; no secret text |
| Sensitive-data exclusion | Private keys, cloud keys, JWT, bearer, credential assignments; binary/symlink exclusion |
| Evidence retention configuration | `SCS_R2_RETENTION_DAYS` informational; **no automatic deletion** |
| Private bucket / no AWS | No AWS infrastructure; R2 HTTPS account-level endpoint; no cloud creds in code |

## 4. Automatic synchronization service

- Lightweight host-side Python process; **no Flask background thread**.
- `python -m r2_archive.scheduler`
- Default interval 60s; `--interval`, `SCS_R2_INTERVAL_SECONDS`.
- One worker via `monitoring/r2/scheduler.lock`; PID `scheduler.pid`.
- Heartbeat `monitoring/r2/scheduler.json`; logs `monitoring/r2/logs/`.
- `start`, `stop`, `restart`, `status`, `health`, `once`, `sync`, `retry`,
  `verify`, `config`.
- Windows PowerShell: `scripts/r2-sync.ps1`.
- Git Bash / Linux: `scripts/r2-sync.sh`.
- Not started inside the restricted Kubernetes pod; not part of `create_app`.
  No unsafe Kubernetes change is made. Operators start it on the host.
- `stop`/`restart` verify the target process command line and request
  graceful stop via `scheduler.stop`; they do not force-kill.
- Stop requests finish the current cycle, persist `stopped`, remove PID and
  stop files, and release the lock.

## 5. Dashboard integration

`website/index.html`, `website/script.js`, `website/style.css` add a
**Cloudflare R2 Mirror** panel under Local Evidence Archive without replacing
existing UI. It uses only open read-only `GET /api/r2/status`. It displays:

- cloud connection status + latency
- local storage authoritative
- automatic synchronization running/stopped + interval
- last successful synchronization
- next scheduled synchronization
- uploaded objects
- pending uploads
- failed uploads
- verified objects
- total uploaded data
- evidence categories + object counts
- remote inventory availability (authenticated API/CLI only)
- offline-fallback status

No credential, token, `Authorization`, `Bearer`, or `SCS_ADMIN_TOKEN` is
embedded. No `POST /api/r2/sync` or `/api/r2/download` is called by the
browser. No claim is made that Kubernetes can reach R2. Offline/unconfigured
states are shown honestly; frontend static + offline checks pass.

## 6. Evidence coverage

Strict allow-list in `r2_archive/evidence.py`:

- `alerts`: Falco `monitoring/alerts/alert-log.jsonl`
- `incidents`: `monitoring/incidents/incident-log.jsonl`
- `ai_analysis`: `monitoring/analysis/analysis-log.jsonl`, `monitoring/analysis/*.json`
- `vulnerability_reports`: `security/reports/vulnerability-report.json`
- `supply_chain`: SBOM, dependency, secret, image integrity/signing, k8s policy reports
- `audit`: `monitoring/audit/audit-log.jsonl`
- `assessments`: `docs/reports/*.md`
- `investigations`: `monitoring/cases/*.json`
- `threat_intel`: `monitoring/threatintel/matches.jsonl`

Category filtering: `SCS_R2_CATEGORIES`, `SCS_R2_EXCLUDE_CATEGORIES`.
Tracked evidence excluded by default; `SCS_R2_INCLUDE_TRACKED` opt-in.
Source code, `.env`, `monitoring/r2/r2.env`, credentials, and arbitrary files
are never uploaded. Local evidence is never deleted.

## 7. API endpoints

Open read-only:

- `GET /api/r2/status`
- `GET /api/r2/health`
- `GET /api/r2/stats`

Bearer-token protected reads (`PROTECTED_GET_PREFIXES`):

- `GET /api/r2/objects`
- `GET /api/r2/pending`
- `GET /api/r2/download`

Authenticated mutation (`MUTATING_ROUTES`):

- `POST /api/r2/sync`

Auth uses `SCS_ADMIN_TOKEN`, constant-time comparison, fail-closed `503`,
`401`. Rate limiting applies; downloads + sync use write budget. `R2_KEY_RE`
rejects traversal/absolute keys. Only ledger-known keys by default;
`SCS_R2_DOWNLOAD_REMOTE` opt-in. `source=remote` uses R2 listing with ledger
fallback. No secret in responses.

## 8. Security validation results

Passed in automated tests:

- no tracked real credential assignments
- no secret/access-key/token in API or CLI output
- no token in frontend; no cloud SDK in browser
- endpoint rejection: HTTP, non-Cloudflare host, bucket path, userinfo, query,
  account mismatch; HTTPS + `*.r2.cloudflarestorage.com`; custom endpoint only
  with explicit opt-in
- TLS `CERT_REQUIRED` + certifi; bounded timeout; no redirects
- SSRF blocking of metadata/internal hosts by default
- bearer auth on evidence inventory, raw download, manual sync
- rate limiting + `Retry-After`
- path traversal rejection (`..`, `/`, invalid keys)
- sensitive-data exclusion; tracked-file exclusion; no binary/symlink upload
- upload/download integrity; no partial file kept; no fabricated success
- safe offline handling; no local evidence mutation
- no AWS reintroduction; no k8s/NetworkPolicy change

## 9. Test results (actual counts)

Compilation:

```
python -m compileall -q app security supply_chain monitoring ai audit tests r2_archive
```

Exit 0. All `app`, `security`, `supply_chain`, `monitoring`, `ai`, `audit`,
`tests`, `r2_archive` compile.

R2 suite (isolated):

```
PYTHONPATH=. python -m unittest \
  tests.test_r2_config tests.test_r2_integrity tests.test_r2_evidence \
  tests.test_r2_ledger tests.test_r2_sync tests.test_r2_security \
  tests.test_r2_api tests.test_r2_scheduler
```

- Ran 83 tests
- Passed 83
- Failed 0
- Skipped 0

Per module:

| Module | Tests |
|---|---:|
| test_r2_config | 13 |
| test_r2_integrity | 6 |
| test_r2_evidence | 10 |
| test_r2_ledger | 8 |
| test_r2_sync | 13 |
| test_r2_security | 9 |
| test_r2_api | 18 |
| test_r2_scheduler | 6 |
| **Total** | **83** |

Full regression:

```
PYTHONPATH=. python -m unittest discover -s tests
```

- Ran 252 tests (169 pre-existing + 83 R2)
- Passed 248
- Failed 2
- Skipped 2
- Duration ~15.8s

The 2 failures are environmental, not R2 regressions:
`test_project_image_available` and `test_trivy_image_available` in
`tests/test_security_gate.py`. Docker CLI `29.9.3` is present but the Docker
daemon is not running; `secure-container-sandbox:v5` and
`aquasec/trivy:0.76.2` are unavailable. The 2 skipped tests require the same
Trivy image. No existing module test regressed.

Frontend:

- `node tests/frontend_check.js`: all checks passed
- `node tests/frontend_offline_check.js`: all checks passed

## 10. Docker build validation

**Not performed.** Docker daemon is unreachable:
`failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`.
Client version `29.9.3` is present. The Dockerfile change is additive:

```dockerfile
COPY r2_archive/ ./r2_archive/
```

and `requirements.txt` pins `minio==7.2.20`. Re-run where Docker is available:

```bash
docker build -t secure-container-sandbox:v5 .
```

No container was restarted; no image/container was deleted.

## 11. Live Cloudflare R2 validation — PENDING

No real credentials were provided. `python -m r2_archive status --probe`
returns `state=not_configured`, `credentials_missing`, `endpoint_missing`;
`python -m r2_archive smoke` returns `state=not_configured`. Mock/fake-client
tests are **not** sufficient to declare live cloud integration complete.

Implemented but live-unverified: real authentication; real safe synthetic
upload; real listing; real download; SHA-256 equality on real bytes; real
duplicate prevention; temporary connectivity failure; automatic
recovery/retry; real scheduled synchronization; real dashboard values; object
exists in real bucket. 

See `docs/R2_ARCHIVE.md` §10 for the consolidated live sequence.

## 12. Blockers

1. **Live R2 pending:** no real `R2_ACCESS_KEY_ID` / `R2_SECRET_ACCESS_KEY` /
   `R2_ENDPOINT` provided. User must enter them locally.
2. **Docker build pending:** Docker daemon not reachable; two image-dependent
   tests cannot find `secure-container-sandbox:v5` / `aquasec/trivy:0.76.2`.
3. **No AWS:** no AWS infrastructure to reintroduce.
4. **Kubernetes unchanged:** mirror is host-only; no egress/NetworkPolicy
   change; no live pod validation.

## 13. Exact configuration and startup commands

```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File scripts/r2-configure.ps1
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 start
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 status
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 health
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 restart
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 stop
```

```bash
# Git Bash / Linux
./scripts/r2-configure.sh
./scripts/r2-sync.sh start
./scripts/r2-sync.sh status
./scripts/r2-sync.sh health
./scripts/r2-sync.sh restart
./scripts/r2-sync.sh stop
```

```bash
# Manual + verification
python -m r2_archive config
python -m r2_archive status --probe
python -m r2_archive sync --mode full
python -m r2_archive sync --mode retry
python -m r2_archive sync --mode verify
python -m r2_archive list --remote --limit 50
python -m r2_archive download --key "<key>" --out "./restored.jsonl"
python -m r2_archive smoke
```

Environment (do not commit real values):

```bash
export R2_ENDPOINT="https://<account-id>.r2.cloudflarestorage.com"
export R2_ACCESS_KEY_ID="<access-key-id>"
export R2_SECRET_ACCESS_KEY="<secret-access-key>"
export R2_BUCKET="secure-container-evidence"
export R2_REGION="auto"
export SCS_R2_ENABLED="1"
export SCS_R2_INTERVAL_SECONDS="60"
```

Secrets may instead be entered into gitignored `monitoring/r2/r2.env` via the
configure scripts. Sanitized template: `monitoring/r2/r2.env.example`.

## 14. Created files (R2 work)

Package `r2_archive/`:

- `__init__.py`, `__main__.py`, `config.py`, `client.py`, `integrity.py`,
  `evidence.py`, `ledger.py`, `locking.py`, `sync.py`, `scheduler.py`,
  `status.py`, `cli.py`

Scripts:

- `scripts/r2-configure.ps1`, `scripts/r2-configure.sh`
- `scripts/r2-sync.ps1`, `scripts/r2-sync.sh`

Configuration:

- `monitoring/r2/r2.env.example`

Tests:

- `tests/test_r2_config.py`, `test_r2_integrity.py`, `test_r2_evidence.py`,
  `test_r2_ledger.py`, `test_r2_sync.py`, `test_r2_security.py`,
  `test_r2_api.py`, `test_r2_scheduler.py`

Documentation:

- `docs/R2_ARCHIVE.md`, `docs/R2_ARCHITECTURE.md`, `docs/R2_SECURITY.md`,
  `docs/R2_TESTING.md`, `docs/reports/final_phase2_r2_report.md`

Generated runtime state under `monitoring/r2/` (gitignored) is not committed.

## 15. Modified files (R2 work)

- `app/api.py`
- `requirements.txt`
- `Dockerfile`
- `.gitignore`
- `README.md`
- `PROJECT_PLAN.md`
- `docs/WEBSITE_INTEGRATION_PLAN.md`
- `website/index.html`, `website/script.js`, `website/style.css`
- `tests/frontend_check.js`, `tests/frontend_offline_check.js`

## 16. Existing modules preserved

No Phase 1/Phase 2 module removed. `app`, `security`, `supply_chain`,
`monitoring`, `audit`, `ai`, Kubernetes manifests, existing tests, and all
existing local evidence remain. Module 6 remains **Local Evidence Archive**;
R2 is an optional mirror, not a replacement. Pre-existing uncommitted
AWS-removal changes and k8s modifications are preserved untouched.

## 17. Final Git status

No commit, no push. `git diff --check` passes. The working tree contains the
pre-existing 28+ uncommitted changes plus the R2 additions listed above; a
pre-existing untracked nested `Final Year Project - Phase2/` is left untouched;
gitignored `monitoring/r2/` runtime state and `__pycache__` are not tracked.
