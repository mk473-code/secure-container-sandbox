# Phase 2 final deployment instructions (adopted Alpine architecture)

## Final release candidates

| Role | Tag | Image digest |
|---|---|---|
| Sandbox (Kubernetes workload) | `secure-container-sandbox:phase2-sandbox-rc4` | `sha256:d0b45d09639b38f3c1fa8aa0b57fa141725355faa75101bdf8e4d0eead07fbf6` |
| Management (trusted host) | `secure-container-sandbox:phase2-management-rc5` | `sha256:dc13d5d293de6094b5fb20a78bd497e2d18c99784cb708121fd4bd0a28a4203f` |
| Rollback (preserved) | `secure-container-sandbox:v5` | existing digest unchanged |

Base image (pinned): `python:3.11-alpine@sha256:7fbad8e4652eae0186429a6f26cf5b23e27e8c6fd7ac4d0cfd7a6988cdeea1e1`.
Python dependencies remain pinned in `requirements.txt`. `apk update && apk upgrade --no-cache`
applies current supported security updates at build time.

## Build

```bash
cd "C:\Final Year Project"
docker build --no-cache --target sandbox -t secure-container-sandbox:phase2-sandbox-rc4 .
docker build --no-cache --target management -t secure-container-sandbox:phase2-management-rc5 .
```

## Security gate (unchanged CRITICAL/HIGH policy)

The persistent DB at `.trivy-cache/db` was fresh (41 h vs a 72 h limit) and reused.

```bash
python security/gate.py --image secure-container-sandbox:phase2-sandbox-rc4
python security/gate.py --image secure-container-sandbox:phase2-management-rc5
```

Both returned `exit 0`, `0 CRITICAL`, `0 HIGH`, `GATE: PASS`. Signed evidence JSON:
`security/vulnerability-report-sandbox-rc4.json` and
`security/vulnerability-report-management-rc5.json`.

## Deploy (executed, approved)

```bash
kubectl set image deployment/secure-container-sandbox \
  -n secure-container-sandbox sandbox-app=secure-container-sandbox:phase2-sandbox-rc4
kubectl rollout status deployment/secure-container-sandbox \
  -n secure-container-sandbox --timeout=180s
```

Verified after rollout: `1/1 Ready`, image `phase2-sandbox-rc4`,
`runAsNonRoot=true`, uid/gid/fsGroup `100/101/101`,
`allowPrivilegeEscalation=false`, `readOnlyRootFilesystem=true`,
memory limit `256Mi`, liveness/readiness `/health`, ServiceAccount `sandbox-api`.

## Rollback (not executed; preserved)

```bash
kubectl set image deployment/secure-container-sandbox \
  -n secure-container-sandbox sandbox-app=secure-container-sandbox:v5
kubectl rollout status deployment/secure-container-sandbox \
  -n secure-container-sandbox --timeout=180s
```

## Management image runtime

```bash
docker run --rm -p 5000:5000 \
  -v "C:\Final Year Project\monitoring\r2:/app/monitoring/r2:rw" \
  -v "C:\Final Year Project\monitoring\phase2:/app/monitoring/phase2:rw" \
  secure-container-sandbox:phase2-management-rc5
```

Expected: `/health` 200, `/phase2` 200, `/api/auth/me` 401,
`/api/auth/recovery-status` 200 (reports `configured=false` until SMTP is set).
R2 config/probe verified true with mounted credentials; SMTP is fail-closed.

## Sandbox diagnostic without kubectl

The image contains no kubectl. The optional `/api/sandbox` endpoint reads the same
namespace/deployment/pods through the Kubernetes API using the mounted read-only
ServiceAccount token and the existing RBAC — no new permissions, no shell, no new binary.
Verified in-cluster: `available=true`, all five Module 3 security controls reported true.
Standalone containers without a ServiceAccount still return HTTP 503 (`kubectl_not_available`),
which is the documented no-cluster behavior.

## Automatic startup / persistent operation (Windows)

Registered Task Scheduler tasks (current user, no credentials in arguments):

| Task | Trigger | Action |
|---|---|---|
| `SecureContainerSandbox_Startup` | At logon | `scripts\startup-orchestrator.ps1` - bounded Docker/K8s wait, backend start, R2 ensure |
| `SecureContainerSandbox_Watchdog` | Every 2 min | `scripts\service-watchdog.ps1` - bounded health/recovery, no duplicates |
| `SecureContainerSandbox_R2Sync` | Every 1 min | `scripts\r2-task-tick.ps1` - R2 evidence sync |

Stable local URLs:
- Phase 1 Dashboard: `http://127.0.0.1:5001/dashboard`
- Phase 2 SOC: `http://127.0.0.1:5001/phase2`
- User login: `http://127.0.0.1:5001/login`
- Admin login: `http://127.0.0.1:5001/admin/login`
- Health: `http://127.0.0.1:5001/health`

Desktop shortcuts: `Secure Container Sandbox - Dashboard.url`, `Secure Container Sandbox - SOC.url`.

Emergency stop/restart:

```powershell
Stop-ScheduledTask -TaskName 'SecureContainerSandbox_Watchdog'
Stop-ScheduledTask -TaskName 'SecureContainerSandbox_Startup'
powershell -ExecutionPolicy Bypass -File scripts\r2-sync.ps1 stop

Start-ScheduledTask -TaskName 'SecureContainerSandbox_Startup'
Start-ScheduledTask -TaskName 'SecureContainerSandbox_Watchdog'
powershell -ExecutionPolicy Bypass -File scripts\r2-sync.ps1 task-start
```

## Owner actions still required

1. **R2 old-token revocation**: Owner reported both old tokens revoked and production token
   active. Post-revocation connectivity and fresh SHA-256 smoke verification passed; R2
   scheduler is running and healthy. Keep credentials restrictive and do not expose values.
2. **Configure SMTP**: `SCS_SMTP_HOST`, `SCS_SMTP_PORT`, `SCS_SMTP_FROM`,
   `SCS_PHASE2_RECOVERY_BASE_URL`, optionally `SCS_SMTP_USER`/`SCS_SMTP_PASSWORD`,
   `SCS_SMTP_SECURITY=starttls` by default. No delivery is simulated; verify real recovery
   email after configuration.
3. **Controlled Windows restart verification** (owner approval): required before claiming
   unattended presentation readiness. Docker Desktop was unresponsive during this closure
   pass; startup scripts were hardened with bounded timeouts but full auto-restore was not
   end-to-end verified.
4. **Consolidated GitHub release approval**: required before any commit, tag, merge, or push.
