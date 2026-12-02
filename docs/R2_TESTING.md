# R2 Evidence Mirror — Testing Guide

## Commands

```bash
# Python compilation (all packages)
python -m compileall -q app security supply_chain monitoring ai audit tests r2_archive

# R2 suite (91 tests)
PYTHONPATH=. python -m unittest \
  tests.test_r2_config \
  tests.test_r2_integrity \
  tests.test_r2_evidence \
  tests.test_r2_ledger \
  tests.test_r2_sync \
  tests.test_r2_security \
  tests.test_r2_api \
  tests.test_r2_scheduler -v

# Full project regression suite
PYTHONPATH=. python -m unittest discover -s tests -v

# Frontend static + offline behaviour
node tests/frontend_check.js
node tests/frontend_offline_check.js
```

## R2 test coverage

| Module | Tests | What is verified |
|---|---:|---|
| `tests/test_r2_config.py` | 13 | Valid Cloudflare endpoint, account-ID derivation, missing credentials, HTTP rejection, custom-endpoint rejection, bucket-path rejection, account mismatch, disabled mode, file parsing, environment precedence, redaction, bounded limits, category selection |
| `tests/test_r2_integrity.py` | 6 | SHA-256 file/bytes equality, stable snapshot, partial JSONL trimming, size limit, unstable source rejection, source file never modified |
| `tests/test_r2_evidence.py` | 10 | Strict allow-list, arbitrary source/env exclusion, tracked exclusion/opt-in, category selection, sensitive labels, private key/JWT detection, binary exclusion, oversize exclusion, unknown paths, unique category names |
| `tests/test_r2_ledger.py` | 8 | Idempotent insert, upload/dedupe, attempts/failure thresholds, real stats/categories, run history, state round-trip, pagination, no row deletion |
| `tests/test_r2_sync.py` | 13 | Discovery, real upload + metadata integrity, content-addressed dedupe, changed-content new key, retry/backoff recovery, integrity mismatch, offline run record, automatic recovery, remote adoption, concurrent refusal, stop event, verify-mode corruption, backoff cap/terminal error |
| `tests/test_r2_security.py` | 9 | No tracked real credentials, quick status does not create a ledger, offline status, local inventory, CLI redaction, CLI key validation, unknown-key refusal, disabled sync honesty, redacted config |
| `tests/test_r2_api.py` | 18 | Open status/stats/health, token-required inventory/pending/download, ledger inventory, empty pending, traversal keys, disabled download, sync auth/mode/disabled, SSRF endpoint rejection, HTTP rejection, credential redaction, rate limiting |
| `tests/test_r2_scheduler.py` | 14 | Stopped status, one-shot cycle, duplicate-worker refusal, heartbeat + graceful shutdown, external stop-file shutdown, Windows task mode status, missing task state, task-tick heartbeat, valid JSON state |
| **Total** | **91** | |

All 91 R2 tests pass in this environment. They use an in-memory S3-compatible
double and temporary directories; no network, cloud credentials, Docker, or
cluster access is required.

## Full regression result

- Total tests: **315** (final suite including all Phase 2 auth/enhancement/API/evidence tests and 91 R2 tests)
- Passed: **311**
- Failed: **2** — `test_project_image_available`,
  `test_trivy_image_available` in `tests/test_security_gate.py`. The Docker
  CLI is installed but the Docker daemon/images (`secure-container-sandbox:v5`,
  `aquasec/trivy:0.76.2`) were unavailable when the suite ran; this is an
  environment prerequisite, not an R2 regression.
- Skipped: **2** — the real Trivy scan tests that depend on the same image.

Frontend checks:

- `node tests/frontend_check.js` — all checks pass, including:
  - `/api/r2/status` is referenced
  - `/api/r2/sync` and `/api/r2/download` are **not** referenced by the
    browser code
  - the frontend contains no `SCS_ADMIN_TOKEN`, `Authorization`, or `Bearer`
  - all R2 panel element IDs are present and unique
- `node tests/frontend_offline_check.js` — all checks pass, including the R2
  panel showing `unavailable` rather than a fabricated online state when the
  backend is down.

## Compilation

`python -m compileall -q app security supply_chain monitoring ai audit tests r2_archive`
exits 0.

## Docker build validation

Not performed: the Docker daemon was not reachable from this environment
(`docker version` failed with `dockerDesktopLinuxEngine` not found). The
Dockerfile change is additive:

```dockerfile
COPY r2_archive/ ./r2_archive/
```

and `requirements.txt` pins `minio==7.2.20`. The image build should be
revalidated where Docker is available. No container was restarted or removed.

## Live Cloudflare R2 validation — VERIFIED (synthetic only)

Real Cloudflare credentials in gitignored `monitoring/r2/r2.env` were used;
no credential value was printed or committed. Mock/fake-client tests are not
treated as live proof. Verified against the real `secure-container-evidence`
bucket:

1. Authenticate against the real bucket (`connection.ok=true`, `state=online`).
2. Upload a safe synthetic `_smoke` object.
3. List the uploaded object with pagination (`listed=true`, `next_cursor`).
4. Download the object.
5. Verify SHA-256 equality (`sha256_match=true`).
6. Confirm content-addressed duplicate prevention on repeated `smoke`
   (`duplicate_prevented=true`; no re-upload).
7. Confirm object exists in the real bucket.
8. Verify host-side API: `/api/r2/status`, `/api/r2/health`,
   `/api/r2/stats`, token-protected `/api/r2/objects`,
   `/api/r2/pending`, `/api/r2/download`.
9. Verify dashboard `/dashboard` serves the R2 panel and frontend checks.
10. Confirm scheduler status is `running=false`, `state=stopped`.

Separate offline regression tests cover temporary connectivity failure,
offline fallback, retry/backoff, automatic recovery, scheduler lifecycle,
and graceful shutdown. Scheduler was left stopped. No real project evidence
was uploaded. Synthetic verification used explicit test-client opt-in.

## Windows scheduler persistence - VERIFIED

Root cause: console-attached child processes were terminated with the
launching shell/OpenCode job, and `schtasks`-created tasks with battery
conditions did not tick. The verified fix uses `Register-ScheduledTask` with
an explicit current-user minute trigger, battery-safe settings, absolute
paths and no credentials in arguments.

Live test:

- Started via `scripts/r2-sync.ps1 start`.
- Launching shell exited; Task Scheduler continued independently.
- 6.5-minute observation: `tick_count` advanced from 3 to 9 (six recurring
  healthy cycles), `last_state=healthy`, `failed=0`, `stale=false`.
- Lifecycle log contains `task_tick_start`, `sync_cycle_start`,
  `sync_cycle_finished`, `task_tick_finished` for each cycle.
- Duplicate `start` reported "already registered".
- `restart` stopped/unregistered and recreated the task successfully.
- `stop` created `scheduler.stop`, unregistered the task, wrote
  `shutdown_reason=operator_stop` and reported `running=false`.

See `docs/reports/r2_connectivity_fix_report.md` and `docs/R2_ARCHIVE.md`.

