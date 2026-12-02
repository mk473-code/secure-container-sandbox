# Final targeted image architecture assessment (Phase 2, frozen scope)

Validated 2026-12-01. Experimental tags only. No existing image, running deployment,
Kubernetes object, evidence object, or repository commit was changed.

## Constraints and method

- Reused the verified persistent Trivy DB: age 40.29 h at start, 72 h freshness limit.
  No DB re-download and no gate policy change.
- Gate thresholds remained `CRITICAL`, `HIGH`; fail-closed behavior unchanged.
- Every candidate was built from the current repository sources and scanned with the
  same `security/gate.py` used for the release candidates.
- Baseline: `phase2-sandbox-rc3` / `phase2-management-rc4` = 56 HIGH each (0 CRITICAL),
  gate BLOCK.

## 1. Supported distroless Python runtime — **unsuitable**

Candidate: `gcr.io/distroless/python3-debian12:nonroot` (Python 3.11.2, glibc 2.36,
UID 65532), built with a multi-stage venv from pinned
`python:3.11-slim-bookworm@sha256:ef56...` (Python 3.11.18, glibc 2.36) so C extensions
match the runtime. Build succeeded.

Scan result (`phase2-sandbox-distroless-exp`):

```text
CRITICAL: 2, HIGH: 119, total: 121 -> GATE: BLOCK (exit 1)
```

Findings came from Debian 12 packages in the distroless base: `python3.11-minimal` (10),
`libpython3.11-minimal` (10), `libpython3.11-stdlib` (10), `krb5`/`gssapi` libraries (64),
`libexpat1` (12), `libsqlite3-0` (6), `libuuid1` (3), `zlib1g` (2, including
CRITICAL `CVE-2023-45853`), ncurses (2). This is **worse** than the Debian 13 slim baseline
(56). Distroless was therefore rejected; no functional test was needed to rule it out.

## 2. Is kubectl required inside the sandbox image? — **not for management operations**

Code inspection: `app/api.py` is the only in-image consumer. It uses
`shutil.which("kubectl")` and calls read-only `kubectl get namespace/deployment/pods` for
the optional `/api/sandbox` diagnostic endpoint; absence is handled explicitly
(`kubectl_not_available`, HTTP 503). All automated response and Falco operations live
on the trusted host (`monitoring/response.py`, `monitoring/detector.py`) and use the
host's kubectl, not the image's.

Candidate: current Debian 13 slim build with the kubectl ADD/chmod steps removed
(`phase2-sandbox-nokubectl-exp`).

```text
HIGH: 53 (0 CRITICAL), total: 53 -> GATE: BLOCK (exit 1)
```

Removing kubectl clears exactly the 3 upstream-unfixed Go findings
(`golang.org/x/net` x2, `golang.org/x/text` x1) but the 53 Debian findings remain.
Conclusion: kubectl is **not required** for management or response operations; it only
enables optional in-cluster read-only introspection. Removal alone is insufficient to
satisfy the gate.

## 3. Alpine evaluation (performed because distroless was unsuitable)

Candidate A: pinned `python:3.11-alpine@sha256:7fbad...`, no kubectl
(`phase2-sandbox-alpine-exp`): 16 HIGH, all `krb5-libs`, 0 CRITICAL -> BLOCK.

Candidate B: same base with supported `apk update && apk upgrade --no-cache`
(`phase2-sandbox-alpine-up-exp`, `phase2-management-alpine-exp`):

```text
sandbox:    CRITICAL 0, HIGH 0, total 0 -> GATE: PASS (exit 0)
management: CRITICAL 0, HIGH 0, total 0 -> GATE: PASS (exit 0)
```

This is the only candidate that genuinely satisfies the existing gate without weakening
it.

### Functional verification (Alpine candidates)

| Check | Sandbox | Management |
|---|---|---|
| Non-root identity | `uid=100(appuser) gid=101(appuser)` | same |
| Matches K8s `runAsUser/runAsGroup/fsGroup` | yes (100/101/101) | n/a |
| `/health` | 200 `{"status":"healthy"}` | 200 `{"status":"healthy"}` |
| `/api/health` | 200, `1.0.0-phase1-read-only` | — |
| `/api/config`, `/api/modules` | 200 | — |
| `/phase2` | 404 (isolation preserved) | 200 |
| `/api/auth/me` | not in sandbox image | 401 (protected) |
| Python deps on musl | Flask 3.0.3, MinIO 7.2.20, Argon2 25.1.0, pycryptodome 4.6.0 import OK | same + `r2_archive`/`phase2` import OK |
| Credential content audit | 0 hits (4975 files) | 0 hits (5027 files) |

Trade-off: without in-image kubectl, the optional `/api/sandbox` live introspection
endpoint returns 503 (graceful). Host-side Falco detection, automated response, R2
archive, authentication and the Phase 2 console are unaffected. The `sandbox-api`
read-only service account would become unused if this image were adopted.

## 4. Decision

- **Reject distroless**: 121 findings (2 CRITICAL) versus 56 baseline.
- **Keep kubectl only if in-cluster introspection is required**; it is not required for
  management operations, and removing it yields 53 findings (still BLOCK).
- **Alpine + `apk upgrade` is the technically valid alternative**: 0 findings on both
  images, full functional compatibility, identical non-root UID/GID to the Kubernetes
  securityContext, and no gate weakening.

**FORMALLY ADOPTED (owner approval received).** The successful Alpine configuration was
integrated into the official multi-target `Dockerfile` and rebuilt as:

```text
secure-container-sandbox:phase2-sandbox-rc4
  sha256:d0b45d09639b38f3c1fa8aa0b57fa141725355faa75101bdf8e4d0eead07fbf6
secure-container-sandbox:phase2-management-rc5
  sha256:dc13d5d293de6094b5fb20a78bd497e2d18c99784cb708121fd4bd0a28a4203f
```

Both exact formal digests were re-scanned with the unchanged HIGH/CRITICAL gate and
returned 0 findings / PASS. The sandbox RC4 was deployed to Docker Desktop Kubernetes
after the gate passed. The optional `/api/sandbox` diagnostic was preserved without
kubectl through the existing read-only ServiceAccount and Kubernetes API (`available=true`,
all five security controls detected in-cluster). Deployment instructions:
`docs/PHASE2_DEPLOYMENT_INSTRUCTIONS.md`.

Experimental tags remain preserved for review:

```text
secure-container-sandbox:phase2-sandbox-nokubectl-exp
secure-container-sandbox:phase2-sandbox-distroless-exp
secure-container-sandbox:phase2-sandbox-alpine-exp
secure-container-sandbox:phase2-sandbox-alpine-up-exp      (gate PASS)
secure-container-sandbox:phase2-management-alpine-exp      (gate PASS)
```

Existing images (`phase2-sandbox-rc1`, `phase2-sandbox-rc3`, `phase2-management-rc4`,
`v5`) and the running deployment (`phase2-sandbox-rc1`, 1/1 Ready) are unchanged.

## 5. Upstream blockers documented, not suppressed

- Debian 13 slim: 53 findings with no published fix (util-linux families, ncurses,
  sqlite3, openssl, perl-base).
- Official kubectl: 3 unfixed Go findings in the newest stable v1.37.3.
- Distroless Debian 12: 2 CRITICAL + 119 HIGH from its own base packages.
- None of these were reclassified, suppressed, or excluded from the gate.

No commit, tag, merge, or push was performed.
