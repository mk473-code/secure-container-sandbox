# Phase 2 Technical Operations Guide

## Installation

```bash
cd "C:\Final Year Project"
python -m pip install -r requirements.txt
```

Runtime dependencies are Flask, MinIO SDK and Argon2id support. No AWS SDK.

## Starting the backend

```bash
python app/app.py
```

Phase 1 dashboard: `http://127.0.0.1:5000/dashboard`
Phase 2 SOC site: `http://127.0.0.1:5000/phase2`
Phase 2 user login: `http://127.0.0.1:5000/login`
Phase 2 admin login: `http://127.0.0.1:5000/admin/login`

## Administrator bootstrap

```bash
python -m phase2.admin_bootstrap
```

The command prompts for username, email and password with hidden input. It
creates an approved admin, prints the one-time TOTP secret only, and never
accepts credentials as CLI arguments. Public registration can never create an
admin.

## Phase 2 database

State is stored in `monitoring/phase2/auth.sqlite3` (gitignored). Tables:
`users` (Argon2id hash, role, status, permissions, TOTP secret/recovery codes),
`sessions` (hashed token, hashed CSRF, expiry/revocation), `login_attempts`
(throttling/lockout), `recovery_tokens` (hashed), `audit_log`, `mfa_challenges`.
FIM baselines, generated reports, recovered evidence and notification tests
are also stored under `monitoring/phase2/`.

## Permission matrix

| Capability | User | Admin |
|---|---|---|
| Own overview/workloads/vulnerabilities/alerts/notifications | granted permissions | yes |
| Submit security concern | yes | yes |
| Submit AI question (bounded, offline) | yes | yes |
| Profile email/display name | own only | own only |
| User list/approve/activate/permissions | no | yes |
| Scan/response plan/R2 sync | no | yes |
| Evidence recovery, reports, FIM baseline/check, audit verify | no | yes |
| System health/settings | limited own | yes |

Permissions are enforced server-side with `AuthStore.has_permission`; the
frontend is never trusted. CSRF tokens are required for every state-changing
request.

## API groups

- `/api/auth/*` — registration, login/logout, MFA, recovery, profile, admin user management.
- `/api/phase2/*` — overview, risk, correlation, MITRE, supply chain, incidents,
  timeline, response, compliance, AI, evidence, R2, FIM, audit, reports,
  notifications, health, users, settings.
- `/api/r2/*` — existing R2 status/inventory/download/sync endpoints.

All Phase 2 API responses use `{ok, error, data, csrf_token, generated_at}`.

## Cloudflare R2 scheduler

Windows:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 start
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 status
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 health
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 restart
powershell -ExecutionPolicy Bypass -File scripts/r2-sync.ps1 stop
```

`start` creates an explicit current-user Windows Task Scheduler task named
`SecureContainerSandbox_R2Sync` with a 60-second synchronization interval.
It survives terminal closure and is removed only by an explicit `stop`. It is
not a boot/login trigger and does not require administrator privileges.

POSIX/Git Bash:

```bash
./scripts/r2-sync.sh start
./scripts/r2-sync.sh status
./scripts/r2-sync.sh stop
```

## Evidence generation

```bash
python -m monitoring.investigation
python -m monitoring.threat_intelligence --persist-evidence
```

Investigation cases are written to `monitoring/cases/incident-cases.json`.
Threat intelligence matches require real indicators at
`monitoring/threatintel/indicators/trusted-indicators.jsonl`; no sample
indicators are created automatically.

## Testing

```bash
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python -m unittest tests.test_r2_api tests.test_r2_scheduler -v
node tests/frontend_check.js
node tests/frontend_offline_check.js
node tests/frontend_phase2_check.js
python -m compileall -q app ai monitoring phase2 r2_archive security supply_chain tests
"C:\Program Files\Git\bin\bash.exe" -n scripts/r2-sync.sh
python scripts/validate_manifests.py
git diff --check
```

## Troubleshooting

- `running=false` after `start`: run `python -m r2_archive.scheduler --task-status`.
- `state=stale`: heartbeat age exceeds 2x interval + 15s; check Task Scheduler history and lifecycle log.
- `csrf_invalid`: fetch any auth JSON response and send its `csrf_token` as `X-CSRF-Token`.
- `account_pending`: administrator must approve the account.
- `account_locked`: temporary lockout after repeated failed logins.
- `indicators_unavailable`: add real trusted indicators before enabling threat-intel evidence.

## Known limitations

- Docker daemon/Kubernetes API were unavailable during final validation; manifests were parsed offline only.
- No desktop browser was connected, so Phase 2 frontend validation was static.
- Threat-intel evidence category remains unavailable until real indicators are supplied.
- Unattended R2 synchronization remains operator-controlled; scheduler is left stopped.
