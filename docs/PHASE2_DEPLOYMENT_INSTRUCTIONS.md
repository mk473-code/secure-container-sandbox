# Phase 2 final deployment instructions (adopted Alpine architecture)

## Final release candidates

| Role | Tag | Image digest |
|---|---|---|
| Sandbox (Kubernetes workload) | `secure-container-sandbox:phase2-sandbox-rc4` | `sha256:d0b45d09639b38f3c1fa8aa0b57fa141725355faa75101bdf8e4d0eead07fbf6` |
| Management (trusted host) | `secure-container-sandbox:phase2-management-rc15-task10f` (deployed) | `sha256:dc13d5d293de6094b5fb20a78bd497e2d18c99784cb708121fd4bd0a28a4203f` |
| Rollback (preserved) | `secure-container-sandbox:v5` | existing digest unchanged |

Base image (pinned): `python:3.11-alpine@sha256:7fbad8e4652eae0186429a6f26cf5b23e27e8c6fd7ac4d0cfd7a6988cdeea1e1`.
Python dependencies remain pinned in `requirements.txt`. `apk update && apk upgrade --no-cache`
applies current supported security updates at build time.

## Build

```bash
cd "C:\Final Year Project"
docker build --no-cache --target sandbox -t secure-container-sandbox:phase2-sandbox-rc4 .
docker build --no-cache --target management -t secure-container-sandbox:phase2-management-rc15-task10f .
```

## Security gate (unchanged CRITICAL/HIGH policy)

The persistent DB at `.trivy-cache/db` was fresh (41 h vs a 72 h limit) and reused.

```bash
python security/gate.py --image secure-container-sandbox:phase2-sandbox-rc4
python security/gate.py --image secure-container-sandbox:phase2-management-rc15-task10f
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
  secure-container-sandbox:phase2-management-rc15-task10f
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
| `SecureContainerSandbox_Startup` | At logon | `scripts\startup-orchestrator.ps1` - bounded Docker/K8s/kind context identity wait, backend start, R2 ensure |
| `SecureContainerSandbox_Watchdog` | Every 5 min | `scripts\service-watchdog.ps1` - bounded health/recovery, kind context identity check, no duplicates |
| `SecureContainerSandbox_SecurityMonitor` | Every 5 min | `scripts\security-monitor.ps1` - bounded Falco log processing, kind context identity check, dedupe/retry |
| `SecureContainerSandbox_R2Sync` | Every 10 min | `scripts\r2-task-tick.ps1` - R2 evidence sync tick |

> Note: task intervals/names above reflect the hardened profile; confirm actual Task Scheduler state on the host before release.

## Option D migration (scs-phase2) and NetworkPolicy enforcement

Active cluster (fixed, do not recreate unless separately approved):
- kind cluster: `scs-phase2` (`k8s/kind-scs-phase2.yaml`)
- API server: `https://127.0.0.1:6443` (fixed loopback bind)
- Sandbox NodePort: `127.0.0.1:5500 -> 30080` (Service `k8s/service.yaml`)
- CNI: kindnet (retained)
- NetworkPolicy engine: `kubernetes-sigs/kube-network-policies` v1.1.3 (`k8s/kube-network-policies.yaml`, DaemonSet in `kube-system`, `imagePullPolicy: IfNotPresent`)

Reproducible apply/recovery (existing cluster, no recreation):
```bash
kubectl config use-context kind-scs-phase2
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/rbac.yaml
kubectl apply -f k8s/deployment.yaml
kubectl apply -f k8s/service.yaml
kubectl apply -f k8s/network-policy.yaml
kubectl apply -f k8s/kube-network-policies.yaml
kubectl -n kube-system rollout status ds/kube-network-policies --timeout=120s
kubectl -n secure-container-sandbox rollout status deploy/secure-container-sandbox --timeout=180s
```

Required checks after recovery:
- `kubectl --context kind-scs-phase2 get nodes` shows Ready at `https://127.0.0.1:6443`.
- `kubectl -n kube-system get ds kube-network-policies` shows desired/ready 1/1.
- Sandbox pod Ready; security controls preserved (runAsNonRoot, allowPrivilegeEscalation=false, drop ALL, readOnlyRootFilesystem, seccomp RuntimeDefault).
- `http://127.0.0.1:5500/health` and `http://127.0.0.1:5001/health` return healthy.
- NetworkPolicy negative/positive tests pass (deny non-allowed ingress/egress; allow required DNS + Kubernetes API).

Known environment dependency: kube-network-policies enforces via nftables/NFQUEUE dataplane; on this host's WSL2 kernel (`5.15.167.4-microsoft-standard-WSL2`) nftables netlink rule programming reported `operation not supported/no such file or directory` and no nfqueue rule was observed during acceptance testing, so **actual enforcement could not be proven on this host**. Do not claim enforcement without a passing deny+allow test.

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

1. **R2 credentials hygiene**: keep `/etc/scs-phase2/r2.env` owner-managed/restrictive; rotate/revoke tokens outside the repo as needed. Do not expose values.
2. **Configure SMTP (optional/fail-closed):** `SCS_SMTP_HOST`, `SCS_SMTP_PORT`, `SCS_SMTP_FROM`, `SCS_PHASE2_RECOVERY_BASE_URL`, optionally `SCS_SMTP_USER`/`SCS_SMTP_PASSWORD`, `SCS_SMTP_SECURITY=starttls` by default. No delivery is simulated.
3. **Final release approval**: required before any commit, tag, merge, or push.

## Accepted v2.0.0 native Docker/WSL deployment (Stage 10/11 accepted)

This is the accepted runtime for the v2.0.0 release (native Docker inside WSL2; no Kubernetes required for the accepted recovery/startup path).

### Components
- **Sandbox:** `scs-phase2-sandbox` (image `secure-container-sandbox:phase2-sandbox-rc4`, internal `scs-sandbox-net`, read-only/cap-drop/no-new-privileges/resource limits/healthcheck).
- **Proxy:** `scs-phase2-sandbox-proxy` (nginx, host `127.0.0.1:5500` -> sandbox; stable upstream `scs-phase2-sandbox`).
- **Management:** `scs-phase2-management` (Phase 2 dashboard/API, host `127.0.0.1:5001`, session+RBAC).
- **Runtime sensor:** Tracee `aquasec/tracee:0.24.1` scoped to current sandbox container ID; monitor/status timers active.
- **Recovery:** guarded producer/runner/dispatcher/helper; signed snapshot-bound requests; protected config `/etc/scs-phase2/recovery.env` (root 0600); destructive auth disabled by default.
- **R2 sync:** existing host-side sync + systemd timer; config `/etc/scs-phase2/r2.env` (protected, not committed).

### Protected config (Linux/WSL)
- `/etc/scs-phase2/startup.env` (0600): compose/runtime/host root paths.
- `/etc/scs-phase2/recovery.env` (0600): destructive gate, pinned IDs/image/compose path, status/log paths.
- `/etc/scs-phase2/r2.env` (0600): R2 credentials/config (owner-managed; never commit).

### Install/startup (accepted)
- Install Linux scripts/units: `scs-phase2-start.sh`, `scs-phase2-stop.sh`, `scs-phase2-firewall.sh`, `scs-phase2-common.sh`, `scs-phase2-tracee.sh`, `scs-phase2-r2-sync.sh` under `/usr/local/lib/scs-phase2/`; install `scs-phase2-startup.service` + timers; `systemctl enable scs-phase2-startup.service`.
- Windows keepalive (per user): Startup-folder `SCS-Phase2-Startup.cmd` runs `C:\ProgramData\scs-phase2\Start-SCSPhase2.ps1` which keeps WSL alive (`wsl.exe -d Ubuntu-24.04 --exec sleep infinity` anchor). It does not start the stack.
- Boot/start flow: `scs-phase2-startup.service` runs start script: load env -> lock -> compose --no-start -> apply nft firewall before sandbox -> start sandbox/proxy/management (health-gated) -> rescope/start Tracee -> publish status -> enable/start timers.

### Shutdown / emergency stop
```bash
sudo systemctl stop scs-phase2-startup.service
# or
sudo /usr/local/lib/scs-phase2/scs-phase2-stop.sh
```
Stop does not delete evidence/data. Destructive response remains disabled.

### Configuration
- Keep `SCS_ALLOW_DESTRUCTIVE_RESPONSE=false` unless an explicitly authorized controlled recovery is being run; disable immediately after.
- Tracee scope follows current sandbox ID (startup/rescope logic handles replacement).
- R2 requires valid credentials in `/etc/scs-phase2/r2.env`; probe before relying on sync.

### Troubleshooting
- Check service/timers: `systemctl status scs-phase2-startup.service scs-phase2-tracee-monitor.timer scs-phase2-status-publisher.timer scs-phase2-r2-sync.timer --no-pager`.
- Check containers/endpoints: `docker ps --format '{{.Names}}\t{{.Status}}'`; `curl -I http://localhost:5001/`; `curl -I http://localhost:5500/`.
- Tracee scope: `docker inspect --format '{{.Config.Cmd}}' scs-phase2-tracee` must include current sandbox ID.
- Recovery status (RBAC, sanitized): Phase 2 API `/api/phase2/recovery-status` (management session). Raw txs under `/var/lib/scs-phase2/response/transactions/` (protected).
- If startup fails on lock/runtime dir: ensure runtime dir exists and rerun start script (fixed to create dirs before lock).

### Recovery (accepted, guarded)
- Normal mode: destructive disabled; no automated destructive action.
- Controlled recovery (authorized only): one fresh signed snapshot-bound request, dispatcher runs with destructive env set, then disable destructive auth immediately. Acceptance evidence: tx `recovery-811da846a4588405cdea11b907f394ba-ca8e0e20809acb9d98e5bc2ed069077b5bef1e71b91114f61357de7a64c7bf12`, `recovered`, 48.99s, 13/13 steps, endpoints 200, Tracee reacquired, evidence preserved.

### Known limitations
- Destructive recovery not armed by default; producer/dispatcher timers disabled.
- WSL keepalive depends on Windows Startup-folder launcher; vmIdleTimeout unchanged.
- R2 depends on valid credentials/connectivity.
- Full pytest suite is environment-sensitive on this Windows host (pytest internal PosixPath collection/run error observed); focused regression passed.
