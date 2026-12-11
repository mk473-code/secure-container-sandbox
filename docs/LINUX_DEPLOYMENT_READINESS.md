# Phase 2 Linux Deployment Readiness (Prepared)

Status: **prepared locally; not deployed on target Linux host** (no live infrastructure repair loops performed).

## 1. Scope / preservation
- Preserve: source code, git history, `monitoring/phase2/` auth DB, evidence (`monitoring/alerts`, `monitoring/incidents`, `monitoring/cases`, `monitoring/threatintel`), configs (`/etc/scs-phase2/*` equivalents), Trivy reports, Helm/K8s manifests.
- Do not copy: `__pycache__`, `.pytest_cache`, `.venv`, `tmp_*`, logs, secrets in plaintext exports.

## 2. Compatibility matrix (supported target)

| Component | Supported / recommended | Notes |
|---|---|---|
| OS | Ubuntu 24.04 LTS (kernel 6.8+ generic) or Debian 12 with 6.1+ | Use distro kernel with BTF + eBPF enabled. Avoid custom WSL2 kernels with BPF verifier regressions. |
| Container runtime | Docker Engine 27+/28+ (containerd) | Native Linux Docker; no Docker Desktop dependency. |
| Kubernetes (optional path) | kind v0.24+ / k3s / kubeadm, K8s 1.30-1.32 | Sandbox manifests in `k8s/`. |
| Falco chart/app | Falco chart 9.1.0 / Falco 0.44.1 (pinned) | `monitoring/falco-values.yaml` is source of truth. |
| Falco driver | `modern_ebpf` on supported BTF kernel; fallback `kmod` only on kernels with module build support | WSL2 custom kernels may fail BPF verifier (observed). Validate with `falco --version` + probe load test. |
| Python | 3.11+ | venv for management scripts. |
| Trivy | 0.69.x | Local DB cache allowed; gate requires CRITICAL/HIGH=0. |

## 3. Falco persistent values (fixed)
- Rules-only install: `falco-rules:5` only.
- `falcoctl.config.artifact.allowedTypes: [rulesfile]` prevents duplicate plugin install.
- Container plugin copied from pinned Falco image init container (`install-container-plugin`).
- No `falcoctl version artifact install` command override.
- Source: `monitoring/falco-values.yaml`.

## 4. Reproducible image build + Trivy + immutable identity
```bash
# build (pinned Dockerfile)
docker build --no-cache --target sandbox -t secure-container-sandbox:phase2-sandbox-rc4 .
docker build --no-cache --target management -t secure-container-sandbox:phase2-management-rc15-task10f .

# immutable IDs
docker image inspect --format '{{.Id}} {{index .RepoDigests 0}}' secure-container-sandbox:phase2-sandbox-rc4

# genuine Trivy scan (exact image)
trivy image --format json --output security/vulnerability-report-sandbox-rc4.json secure-container-sandbox:phase2-sandbox-rc4
python security/gate.py --image secure-container-sandbox:phase2-sandbox-rc4

# deploy by immutable digest (preferred)
kubectl -n secure-container-sandbox set image deploy/secure-container-sandbox sandbox-app=secure-container-sandbox@sha256:<manifest-digest>
kubectl -n secure-container-sandbox rollout status deploy/secure-container-sandbox
kubectl -n secure-container-sandbox get pod -o jsonpath='{.items[0].status.containerStatuses[0].imageID}'
```
Identity rule: verify pod runtime `imageID`/digest against scanned report image identity; do not equate tag-only names or mismatched digests.

## 5. Native Linux startup/recovery (implemented scripts)
- Authoritative: `systemd scs-phase2-startup.service` + `phase2/linux/scs-phase2-start.sh`.
- Startup order: load env -> lock -> compose --no-start -> firewall -> sandbox -> proxy -> management (health-gated) -> Tracee scoped to current sandbox -> publish status -> enable timers.
- Watchdog/timers: `scs-phase2-tracee-monitor.timer`, `scs-phase2-status-publisher.timer`, `scs-phase2-r2-sync.timer` (response producer/dispatcher remain disabled by default).
- Recovery: guarded helper (`scripts/docker_response_helper.py`) with destructive auth disabled (`SCS_ALLOW_DESTRUCTIVE_RESPONSE=false`).

## 6. Production HTTPS (owner-approved only)
- Serve management backend behind TLS reverse proxy (Caddy/Nginx) bound to private interface; expose only HTTPS 443.
- Keep sandbox internal-only; proxy public traffic only to management UI/API as intended.
- Required: secure cookies (`Secure`, `HttpOnly`, `SameSite`), CSRF enabled, RBAC+MFA, strong secrets in `/etc/scs-phase2/*.env` (0600 root).
- Do not expose without owner approval. Do not purchase domain/hosting without approval.

## 7. Minimum / recommended requirements
| | Minimum (demo/lab) | Recommended (stable) |
|---|---:|---:|
| CPU | 4 cores | 6-8 cores |
| RAM | 8 GB (tight) | 16 GB |
| Disk | 40 GB free | 80+ GB SSD free |
| OS | Ubuntu 24.04 LTS | Ubuntu 24.04 LTS |
| Network | outbound for updates/R2/Trivy DB (controlled) | same + stable DNS |

## 8. Exact deployment commands (fresh supported Linux host)
```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl git jq python3 python3-venv
# install Docker Engine (official repo) + compose plugin
# install trivy, helm, kubectl/kind as needed

git clone <PRIVATE_REPO_URL> /opt/scs
cd /opt/scs
sudo ./scripts/linux/install_native_stack.sh
# copy/edit protected envs:
sudo cp phase2/linux/recovery.env.example /etc/scs-phase2/recovery.env
sudo cp phase2/linux/startup.env.example /etc/scs-phase2/startup.env
# edit values, keep SCS_ALLOW_DESTRUCTIVE_RESPONSE=false

sudo systemctl daemon-reload
sudo systemctl enable --now scs-phase2-startup.service
sudo ./scripts/linux/verify_deployment.sh
```

## 9. Migration (existing data)
Use `scripts/linux/migrate_phase2_data.sh` to copy: `monitoring/phase2` DB, evidence dirs, configs, reports, .git. Verify SHA-256 manifest before/after.

## 10. Portable backup
Use `scripts/linux/backup_phase2_portable.sh <dest>`; creates encrypted tarball + SHA256SUMS. Restore with `restore_phase2_portable.sh`.

## 11. Pending (requires target Linux host / owner approval)
- Falco modern_ebpf validation on supported kernel (WSL2 kernel incompatible).
- One genuine Trivy scan matching deployed immutable image on target.
- Backend reload/live dashboard verification on target.
- Full controlled restart acceptance on target.
- Public HTTPS exposure only with owner approval.
