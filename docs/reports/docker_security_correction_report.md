# Docker Packaging and Security Correction Report

## 1. Root causes

| Confirmed issue | Root cause |
|---|---|
| `secure-container-sandbox:phase2-final` contained `monitoring/r2/r2.env` | `.dockerignore` did not explicitly exclude that path; `COPY monitoring/ ./monitoring/` copied it into the image. |
| Image contained `r2-ledger.sqlite3` and scheduler/auth state | Runtime SQLite/lock/heartbeat state was not excluded from the build context. |
| Image contained `monitoring/phase2/auth.sqlite3` and `.auth-key` | `.dockerignore` did not exclude the Phase 2 runtime state directory. |
| `phase2/` package absent | Dockerfile never copied `phase2/`. |
| `website-phase2/` absent | Dockerfile never copied `website-phase2/`. |
| Build succeeded with missing Phase 2 components | Build smoke check only ran `python -c "import app.app"`; no route, asset or auth initialization validation. |
| Initialization failures could be hidden | `app/app.py` wrapped Phase 2 blueprint registration in broad `try/except: pass`. |

Image-layer audit of the old `phase2-final` image found 14 sensitive paths across two layer blobs, including `r2.env`, `r2-ledger.sqlite3`, `auth.sqlite3`, `.auth-key`, scheduler state and audit logs. No secret values were displayed.

## 2. Files changed

- `.dockerignore` — explicit exclusions for credentials, runtime databases, auth state, keys, private evidence, generated reports, logs and nested repository.
- `Dockerfile` — multi-target build:
  - `sandbox`: Phase 1 only, no Phase 2/auth/R2 management packages or website.
  - `management`: complete Phase 2 backend/website and R2 package, still without credentials/state.
- `app/app.py` — explicit `SCS_PHASE2_MODE`; full mode fails closed if Phase 2 imports/assets are unavailable; sandbox mode explicitly omits privileged APIs.
- `app/phase2_site.py` — supports `/website-phase2` in container and repo-local development path.
- `scripts/validate_startup.py` — new fail-closed route/asset/auth validation for both modes.
- `requirements.txt` — explicit `argon2-cffi==25.1.0` pin.
- This report.

No Kubernetes manifests, NetworkPolicy, live workload, Docker image, credential, cache or evidence was deleted or modified by this correction. Only new images were built.

## 3. Corrected deployment architecture

- **Sandbox target**: restricted Kubernetes workload, `SCS_PHASE2_MODE=sandbox`, only Phase 1 APIs/assets. No Phase 2 auth, R2 credentials or host management state.
- **Management target**: trusted host-side management application, `SCS_PHASE2_MODE=full`, includes `phase2/`, `website-phase2/`, `r2_archive/`, and the sanitized R2 template. Credentials/runtime state are mounted only at runtime on the trusted host.
- Both targets run as UID 100 (`appuser`).

## 4. Docker build results

Commands:

```bash
docker build --no-cache --target sandbox -t secure-container-sandbox:phase2-sandbox-secfix2 .
docker build --no-cache --target management -t secure-container-sandbox:phase2-management-secfix2 .
```

Both builds completed and produced:

- `secure-container-sandbox:phase2-sandbox-secfix2`
- `secure-container-sandbox:phase2-management-secfix2`

An earlier attempted management tag `phase2-management-secfix1` included temporary auth state created by startup validation; `validate_startup.py` was corrected to remove its temporary state, and `secfix2` images were rebuilt and re-audited.

## 5. Sensitive-file exclusion verification

Layer-blob audit (filenames only; no file contents printed):

| Image | Layer blobs | Sensitive paths |
|---|---:|---:|
| `secure-container-sandbox:phase2-final` (old) | 22 | 14 |
| `secure-container-sandbox:v5` | 18 | 2 (old AWS `.env.example`, no live secret) |
| `secure-container-sandbox:phase2-sandbox-secfix2` | 21 | 0 |
| `secure-container-sandbox:phase2-management-secfix2` | 24 | 0 |

New images contain no `r2.env`, R2 ledger, SQLite auth database, `.auth-key`, scheduler state, Phase 2 runtime state, nested repository, private evidence or auth databases in any layer.

## 6. Container verification

Sandbox container:

```text
uid=100
app=yes
phase2=absent
phase2site=absent
website=yes
startup validation: ok
health=200 api=200 phase2=404
```

Management container:

```text
uid=100
phase2=yes
r2archive=yes
phase2site=yes
r2template=yes
r2env=absent
startup validation: ok
health=200 api=200 phase2=200 login=200 me=401
```

`me=401` confirms protected APIs do not permit anonymous access.

## 7. Regression results

Complete suite with Docker available:

```text
Ran 315 tests
313 passed
1 failure
1 error
Duration 764.394 s
```

The two failures are the real Trivy integration tests:

- `test_real_scan_produces_valid_report`
- `test_real_image_has_high_or_critical_vulns`

Cause: Trivy vulnerability database download timed out at approximately 46% of 138.77 MiB (`context deadline exceeded`). This is an external DB download/network limitation, not a packaging regression. All packaging, auth, RBAC, R2, frontend and security tests otherwise passed.

Startup validation:

```bash
python scripts/validate_startup.py --sandbox          # ok
python scripts/validate_startup.py --require-phase2   # ok
```

## 8. Credential rotation instructions

Operator must rotate credentials because the old image contained the R2 credential file.

1. In Cloudflare R2, rotate the `secure-container-sandbox` API token (do not paste values into chat).
2. On the trusted host, update credentials:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/r2-configure.ps1
```

or:

```bash
./scripts/r2-configure.sh
```

3. Rotate `SCS_PHASE2_SECRET_KEY`, administrator TOTP secrets and recovery codes.
4. Verify permissions remain restrictive:

```powershell
icacls "C:\Final Year Project\monitoring\r2\r2.env"
```

5. Rebuild images after credential rotation. Do not bake the new values into images; mount them at runtime on the trusted host.

## 9. Safe cleanup commands

Do not run without operator approval.

```powershell
docker rmi secure-container-sandbox:phase2-final
docker rmi secure-container-sandbox:phase2-management-secfix1
docker builder prune --filter "until=168h"
```

These commands remove the affected old image tag, the interim tag with temporary auth state from the first corrected build, and older unused build cache. They were **not** executed during this work.

## 10. Exact start commands

Host/management, complete Phase 2:

```bash
cd "C:\Final Year Project"
python app/app.py
```

Management container with runtime state mounted only on a trusted host:

```bash
docker run --rm -p 5000:5000 \
  -v "C:\Final Year Project\monitoring\r2:/app/monitoring/r2:rw" \
  -v "C:\Final Year Project\monitoring\phase2:/app/monitoring/phase2:rw" \
  secure-container-sandbox:phase2-management-secfix2
```

Sandbox container, Phase 1 only:

```bash
docker run --rm -p 5000:5000 secure-container-sandbox:phase2-sandbox-secfix2
```

## 11. Remaining blockers / notes

- Trivy DB download timed out; real vulnerability scan results were not produced in the final suite.
- No Kubernetes live deployment change was made.
- Old affected images remain present because deletion requires approval.
- Credential rotation remains an operator action.
- No browser was connected for live frontend clicking tests.
