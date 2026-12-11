# Final Phase 2 Release Validation Report

Validated: 2026-11-29. All results below are from commands actually executed in this
workspace. No result was inferred, fabricated, or copied from a dry run without saying so.

## 1. Repository and branch

- Repository: `C:/Final Year Project`
- Branch: `fix/falco-sensor-health`
- HEAD: `b954898`
- Nested `Final Year Project - Phase2` untouched.
- Still not performed: commit, tag, push, AWS use, credential deletion, remote evidence
  deletion, image/container deletion, cache deletion, cluster reset.
- Performed under existing operator approval: restrictive ACLs, fresh auth state/session key
  (old state preserved under `monitoring/phase2/pre-rotation-*`), corrected sandbox image
  deployed to Docker Desktop Kubernetes, unused kind containers stopped with restart
  disabled, and one controlled workload-changing Falco response test.

## 2. Issues identified and disposition

### Confirmed and corrected earlier

1. `security/gate.py` had no persistent DB freshness check, bounded download, controlled
   retry, JSON validation, or safe diagnostics. Corrected.
2. Trivy tests did not check `docker info` return codes and assumed the active image must
   contain HIGH/CRITICAL findings. Corrected.
3. Phase 2 auth used a custom HMAC/XOR envelope for TOTP secrets and recoverable recovery
   codes. Corrected to AES-256-GCM and SHA-256 hashed one-time codes.
4. Recovery codes were retrievable via `GET /api/auth/totp/recovery-codes`. Corrected to
   count-only with one-time regenerate.
5. Administrator MFA was not mandatory for privileged API access. Corrected.
6. `monitoring/phase2` state inherited `BUILTIN\Users:(RX)` and `Authenticated Users:(M)`.
   Corrected with `scripts/secure_phase2_state.ps1 -Apply`.
7. `phase2/api.py` evidence recovery used an invalid key-prefix check and leaked a local
   path. Corrected.
8. Unused kind containers were running with `restart=on-failure`. Corrected in this pass:
   `scs-control-plane`, `scs-worker`, `scs-clean-control-plane` are all `exited` with
   `restart=no`. Containers and their data were preserved; nothing was deleted.

### Confirmed and still blocked

9. Real Trivy DB download fails. The active cluster is Docker Desktop
   (`desktop-control-plane`), not kind, so the kind cleanup did not change this.
   A fresh bounded attempt in this pass returned `db_download_timeout`; the underlying
   Docker-side error is `lookup mirror.gcr.io on 192.168.65.7:53: no such host`.
   No real HIGH/CRITICAL scan result exists, so none is claimed.

### Suspected, not proven

- WSL2 is capped at 5 GB memory / 6 processors / 2 GB swap. Earlier control-plane
  restart history may relate to memory pressure, but after stopping the unused kind
  containers the Docker Desktop API is reachable and the deployment rolled out cleanly.
  No WSL2 settings were changed.

## 3. Permanently corrected issues

### Trivy scanning (`security/gate.py`)

- Persistent cache: `SCS_TRIVY_CACHE_DIR` or `PROJECT_ROOT/.trivy-cache`.
- Windows/Git Bash mount normalization via `docker_mount_path`.
- `docker_available()` checks subprocess return codes.
- `ensure_trivy_db()` validates DB presence/freshness, performs bounded
  `--download-db-only`, retries transient failures, fails closed with `TrivyScannerError`.
- Freshness policy: `SCS_TRIVY_DB_MAX_AGE_HOURS` default 72; stale DB cannot be silently
  accepted.
- `--skip-db-update` is used only after DB validation, with bounded
  `SCS_TRIVY_SCAN_TIMEOUT_SECONDS`.
- `parse_trivy_report()` validates JSON and `Results`; `scan_image()` returns one
  PASS/BLOCK decision with exit codes 0 PASS / 1 BLOCK / 2 scanner error.
- HIGH/CRITICAL blocking policy unchanged; `sanitize_diagnostics()` redacts URLs, secrets,
  bearer tokens and Windows paths. `/api/security/scan` returns sanitized diagnostics.

### Authentication and authorization

- TOTP secrets: AES-256-GCM, 12-byte random nonce, authenticated associated data,
  versioned `v1.<base64>` envelope, tamper detection; `pycryptodome==4.6.0` pinned.
- Recovery codes: one-way SHA-256 hashes, single-use atomic consumption, one-time plaintext
  display via `POST /api/auth/totp/recovery-codes/regenerate`.
- Admin privileged APIs fail closed until TOTP enrollment is confirmed; admin login returns
  `mfa_enrollment_required` before enrollment and requires a second factor afterwards.
- Password reset revokes all sessions; MFA replacement requires a valid current factor.
- Argon2id password hashing, CSRF tokens on all state-changing requests, bounded sessions,
  login lockout/rate limiting, workload scoping for non-admin users.
- Login accepts username or email; registration without an explicit username derives it
  from the email local part (browser-found gap, fixed and regression-tested).
- Browser MFA enrollment/code entry uses in-page fields; no blocking `prompt()` flows.
- Sensitive response keys (`csrf_token`, `token`, `secret`, `password`, `authorization`,
  `api_key`, `recovery_code`) are redacted before table rendering.

### Phase 2 state permissions

- Audit-only-by-default script `scripts/secure_phase2_state.ps1`; `-Apply` required to change.
- Applied. Verified ACLs on `.auth-key`, `auth.sqlite3`, WAL/journal files, and
  `monitoring/r2/r2.env` are now limited to `NT AUTHORITY\SYSTEM`,
  `BUILTIN\Administrators`, and the current user. No `Users`/`Authenticated Users` access.
  The preserved `pre-rotation-*` copies carry the same restrictive ACLs.
- No auth database, key, or session state was deleted or replaced.

### Docker architecture

- Multi-target Dockerfile preserved: `sandbox` = Phase 1 only; `management` = full Phase 2
  backend/website/R2 package. Both run as UID 100 with fail-closed startup validation.
- `.dockerignore` excludes credentials, runtime DBs, auth keys, private evidence, generated
  reports, logs and the nested repository.

## 4. Docker images and audits

Release candidates present:

```text
secure-container-sandbox:phase2-sandbox-rc4        (FINAL, adopted, deployed, gate PASS)
secure-container-sandbox:phase2-management-rc5     (FINAL, adopted, gate PASS)
secure-container-sandbox:v5                        (rollback, preserved)
secure-container-sandbox:phase2-sandbox-rc1        (previous deployment, vulnerable)
secure-container-sandbox:phase2-management-rc3     (previous, vulnerable)
secure-container-sandbox:phase2-sandbox-rc3        (intermediate, gate BLOCK)
secure-container-sandbox:phase2-management-rc4     (intermediate, gate BLOCK)
```

Final image digests:

```text
sandbox:    sha256:d0b45d09639b38f3c1fa8aa0b57fa141725355faa75101bdf8e4d0eead07fbf6
management: sha256:dc13d5d293de6094b5fb20a78bd497e2d18c99784cb708121fd4bd0a28a4203f
```

Alpine experimental tags and distroless/nokubectl candidates were preserved; see
`docs/reports/image_architecture_assessment.md`.

The corrected images were built with new tags after remediation. Their content audit
excluded third-party self-test fixtures and found **0 credential-pattern hits**
(7302 / 7356 files scanned). Filename hits were only benign stdlib/library/example
files (`secrets.py`, `secret_scan.py`, `minio/credentials`, `r2.env.example`).

Corrected startup behavior (verified after build):

```text
sandbox rc3:    uid=100(appuser), /health=200, /api/health=200, /phase2=404
management rc4: uid=100(appuser), /health={"status":"healthy"}, /phase2=200
```

Filename-layer audits in this pass: 0 sensitive paths for both `phase2-sandbox-rc1` and
`phase2-management-rc3` (the older affected `phase2-final` had 14).

Content audits (decompressed image layers, excluding third-party library self-test
fixtures such as `Crypto/SelfTest`):

| Image | Files scanned | Credential-pattern hits |
|---|---:|---:|
| `phase2-sandbox-rc1` | 6610 | 0 |
| `phase2-management-rc3` | 6662 | 0 |

Layer-history/ARG audits previously found 0 credential exposures.

Startup behavior:

```text
sandbox rc1:    uid=100, phase2=absent, /health=200, /api/health=200, /phase2=404
management rc3: uid=100, phase2=yes, /health=200, /api/health=200, /phase2=200, /api/auth/me=401
```

## 5. Actual vulnerability scan results

The Trivy DB blocker is **resolved**; real scans now run and the gate fails closed correctly.

Fix applied without weakening the gate:

- `security/gate.py` accepts `--dns <resolver>` (validated, argv-safe) and passes it to
  every Trivy container. Owner command `python security/gate.py --dns 1.1.1.1` was executed
  exactly as supplied. Container DNS resolution of `mirror.gcr.io` then worked (it had
  previously failed with `no such host` through Docker's internal resolver).
- Official DB registries are now tried in priority order:
  `ghcr.io/aquasecurity/trivy-db:2` then `mirror.gcr.io/aquasec/trivy-db:2`
  (overridable with `SCS_TRIVY_DB_REPOSITORIES`). Mirror transfer was extremely slow
  (~75 KiB/s), so the GHCR blob was fetched directly with resumable range requests.
- The 145,603,184-byte GHCR layer was verified against the registry digest
  `sha256:0cd1f8e8...b40c9b` (SHA-256 match) and installed into the persistent
  `.trivy-cache/db/` directory (`trivy.db` + `metadata.json`). DB age at validation: 3.63 h
  against a 72 h freshness limit.
- A real bug surfaced by the real DB was fixed: Trivy writes nanosecond RFC3339 timestamps,
  which Python cannot parse directly; `trivy_db_status()` now truncates to microseconds.
- Persistent caching, freshness checks, bounded subprocesses, JSON validation, sanitized
  diagnostics and the HIGH/CRITICAL block policy are all unchanged.

### Two outstanding tests (now passing)

```text
python -m unittest tests.test_security_gate.SecurityGateLogicTestCase \
  tests.test_security_gate.SecurityGateIntegrationTestCase.test_real_scan_produces_valid_report_and_decision \
  tests.test_security_gate.SecurityGateIntegrationTestCase.test_real_scan_does_not_accept_empty_json
-> Ran 18 tests in 30.238s, OK
```

### Real scans of the final release images

```text
python security/gate.py --image secure-container-sandbox:phase2-sandbox-rc1 --dns 1.1.1.1
  -> exit 1 (GATE: BLOCK)

python security/gate.py --image secure-container-sandbox:phase2-management-rc3 --dns 1.1.1.1
  -> exit 1 (GATE: BLOCK)
```

Both reports (saved under temp report dirs, not in the repository) contain
`CRITICAL: 1`, `HIGH: 92` (93 threshold findings each). Affected packages include Debian
base packages (`openssl`, `util-linux`, `zlib1g`, `libssl3t64`, ncurses), Python packages
(`jaraco.context`, `wheel`) and Go dependencies (`golang.org/x/net`, `golang.org/x/text`,
`stdlib`). No fix version is published for most of the Debian findings.

**Interpretation:** the scanner and gate are proven working end to end with real data, but
both original release candidates are **blocked by real vulnerabilities**. No PASS was
claimed and no policy was relaxed.

### Remediation executed (new RCs)

Actions, all using supported upstream versions:

- Base: `python:3.11-slim@sha256:703284...` (Debian 13.8, Python 3.11.18) replacing the
  older Debian 13.7 digest; `apt-get upgrade --no-install-recommends` at build time.
- Python: pinned `wheel==0.46.3`, `jaraco.context==6.1.0` and `setuptools==84.2.1`.
  The two findings were **vendored inside setuptools 79.0.1**, so upgrading setuptools
  (not just the top-level packages) was required. Both Python findings are gone.
- Go: official `kubectl` upgraded v1.35.0 -> v1.37.3 with its published SHA-256 pinned.
  Threshold findings in that binary fell 36 -> 3.
- No severity threshold, fail-closed behavior, cache logic or gate policy was changed.
  No finding was suppressed. `util-linux`/ncurses/perl packages were intentionally kept:
  removing essential base packages would break the runtime without providing a supported
  fix.

### Before / after comparison

| Image | Before | After | Change | Gate |
|---|---:|---:|---:|---|
| `phase2-sandbox-rc3` | 1 CRITICAL + 92 HIGH = 93 | 0 CRITICAL + 56 HIGH = 56 | -37 (-40%) | **BLOCK** |
| `phase2-management-rc4` | 1 CRITICAL + 92 HIGH = 93 | 0 CRITICAL + 56 HIGH = 56 | -37 (-40%) | **BLOCK** |

Remaining 56 findings per image are **identical/shared**: 53 Debian (mostly util-linux
families, ncurses, sqlite3, openssl, perl-base) with **no fixed version published** in the
verified DB, plus 3 upstream-unfixed Go findings in kubectl v1.37.3
(`CVE-2026-78661`, `CVE-2026-78669` in `golang.org/x/net`; `CVE-2026-56851` in
`golang.org/x/text`). Full per-package/CVE inventory, fix availability and mitigation
options: `docs/reports/vulnerability_remediation_report.md`.

The gate still returns exit 1 (BLOCK) for both corrected images. Mitigations such as the
restricted Pod Security profile, read-only root filesystem, dropped capabilities, seccomp,
NetworkPolicy and read-only `sandbox-api` RBAC reduce exploitability but **do not satisfy
the release gate**. No PASS is claimed. Deployment of the corrected sandbox image was
therefore **not performed**; the running deployment remains `phase2-sandbox-rc1`.

## 6. Cloudflare R2 verification

Current state:

- Connection: online with current production credentials (`configured=true`, endpoint kind
  `cloudflare_r2`, `connection.state=online`, probe OK after owner-reported revocation).
- Ledger: 13 objects, 13 verified, 0 pending, 0 failed (no new evidence uploaded/deleted by
  this pass; smoke objects remain in remote).
- Remote: 16 objects = 13 evidence + 3 smoke.
- SHA-256 smoke verification passed earlier; duplicate prevention verified.
- Live authorized evidence recovery through `/api/phase2/evidence`:
  `status=200`, `ok=true`, `verified=true`, key match and SHA-256 present.

### Credential-rotation verification (completed)

Verified without printing or storing any credential value:

- No stale `R2_*` / `SCS_R2_*` environment overrides; effective credentials match the
  current local config file.
- Active credentials differ from the previously recorded credential pair (non-reversible
  fingerprint comparison only). Previous fingerprints remain recorded for audit:
  access key `731797d451d0`, secret `c2c55d55b076`.
- Fresh unique production-verification object uploaded, listed, downloaded and SHA-256
  verified: `uploaded=true`, `listed=true`, `downloaded_bytes=142`, `sha256_match=true`,
  `RESULT=PASS`. Key:
  `secure-container-sandbox/evidence/_smoke/production-verify-c77fa2baad7c528b5187e4ba.json`.
  No evidence object was deleted or modified.
- Owner reported: both older R2 tokens (`secure-container-sandbox-final`,
  `secure-container-sandbox-r2`) revoked; `secure-container-sandbox-production` remains
  active. Post-revocation connectivity probe passed.

### Automatic synchronization (completed)

- Windows Task Scheduler task `SecureContainerSandbox_R2Sync` recreated and running as the
  current user, minute schedule, hidden, `StartWhenAvailable`, `IgnoreNew`, no credentials in
  task arguments. Action: `scripts\r2-task-tick.ps1`.
- Observed healthy background cycles after revocation: `tick_count` 10 -> 15, `state=running`,
  `last_state=healthy`, `last_error=''`, `last_failed=0`, no new evidence pending.
- Scheduler persistence model: Windows Task Scheduler (survives terminal closure; task removed
  only by explicit stop). Startup orchestrator/watchdog also recreate the task if missing,
  unless `monitoring\r2\scheduler.stop` exists.
- `logs/` and runtime artifacts remain gitignored; restrictive ACLs on `monitoring/r2/r2.env`
  preserved (audit-only check passed). No remote evidence deleted.

## 7. Kubernetes, Falco, and live automated response

- Kubernetes API is reachable; context `docker-desktop`, single node
  `desktop-control-plane` Ready, v1.35.5.
- Deployment `secure-container-sandbox` in namespace `secure-container-sandbox` now runs
  the adopted `secure-container-sandbox:phase2-sandbox-rc4`; rollout succeeded,
  `readyReplicas=1`, ServiceAccount `sandbox-api`. All security settings preserved
  (`runAsNonRoot=true`, uid/gid/fsGroup `100/101/101`, no privilege escalation,
  read-only root filesystem, 256Mi limit, `/health` probes).
- Security settings preserved and verified: `runAsNonRoot=true`,
  `allowPrivilegeEscalation=false`, `readOnlyRootFilesystem=true`, memory limit 256Mi,
  liveness/readiness probes on `/health`.
- Rollback command (not executed):
  `kubectl set image deployment/secure-container-sandbox -n secure-container-sandbox sandbox-app=secure-container-sandbox:v5`
- Falco is live: DaemonSet `monitoring/falco` with pod `falco-btrff` at 2/2 Running and
  emitting real classified syscall events.
- Offline manifest validation passed: namespace 1, deployment 1, service 1,
  network policy 2, RBAC 5 objects.
- No apply of raw manifests, restart, or delete was performed; only the approved image
  patch and the approved controlled response test below.

### Controlled Falco -> response -> recovery test (executed)

Approved workload-changing test executed against the disposable sandbox deployment:

1. A real shell execution in the sandbox container produced a real Falco event
   `Sandbox Shell Spawned` (CRITICAL), scoped to namespace `secure-container-sandbox` and
   container `sandbox-app` (pod `...qdjnb`, image `phase2-sandbox-rc1`). The trigger was a
   diagnostics `kubectl exec ... sh -c` health probe; the detection is genuine, not synthetic.
2. `monitoring/detector.py` classified the real Falco log stream and emitted one CRITICAL
   alert.
3. `monitoring/response.py --alert-file ... --incident-log monitoring/incidents/incident-log.jsonl`
   executed (not `--dry-run`): `isolate_and_replace`, `result=response_complete`.
4. Isolation scaled the Deployment to 0; replacement scaled it back to 1. Verified result:
   new pod `secure-container-sandbox-d647b59c7-j6675` Ready, old pod `...qdjnb` Terminating,
   `replicas=1 ready=1`, image still `phase2-sandbox-rc1`.
5. In-pod health check: `GET http://127.0.0.1:5000/health` -> `{"status":"healthy"}`.
6. Incident record appended (7 -> 8 lines): `severity=CRITICAL`,
   `response_action=isolate_and_replace`, `replacement_status=ready`,
   `verification=all Module 3 security controls intact`, `dry_run=false`.
7. No other deployment, namespace, or cluster object was touched; the responder allow-list
   (`ALLOWED_NAMESPACE=secure-container-sandbox`,
   `ALLOWED_WORKLOADS={secure-container-sandbox}`) was verified before execution.

Live R2 archival of this specific new incident was not triggered, to avoid creating new
remote objects while token rotation is unconfirmed. The archival/recovery path itself was
validated separately as described in section 6.

### Final live validation of the adopted deployment (executed after gate PASS)

Targeted end-to-end check against the new `phase2-sandbox-rc4` workload:

1. Diagnostic without kubectl: `GET /api/sandbox` from inside the pod returned
   `available=true` with all five Module 3 controls detected (`runAsNonRoot`,
   `allowPrivilegeEscalation=false`, `capabilitiesDropAll`, `readOnlyRootFilesystem`,
   `seccompProfile`) via the read-only ServiceAccount/Kubernetes API fallback.
2. Real shell execution (`kubectl exec ... sh -c 'id'`, uid 100) produced a genuine Falco
   `Sandbox Shell Spawned` CRITICAL event tagged with image `phase2-sandbox-rc4`.
3. `monitoring/detector.py` classified the real Falco stream; `monitoring/response.py`
   executed `isolate_and_replace` (not dry-run): `result=response_complete`.
4. Kubernetes events confirmed scale-down to 0 and scale-up to 1; replacement pod
   `secure-container-sandbox-6fc9fdfd8-rljq8` Running, old pod `...47wp7` terminated,
   deployment `1/1 Ready`, image `phase2-sandbox-rc4`.
5. Replacement pod health `{"status":"healthy"}`; `/api/sandbox` again `available=true`
   with all controls true.
6. Incident log 8 -> 9 lines: `severity=CRITICAL`, `response_action=isolate_and_replace`,
   `verification=all Module 3 security controls intact`, `dry_run=false`.
7. Falco daemonset remained 2/2 Running; no other namespace/workload was touched.

## 8. Website and API validation

- Static checks all passed: `tests/frontend_check.js`,
  `tests/frontend_offline_check.js`, `tests/frontend_phase2_check.js`.
- Browser end-to-end validation executed against the local backend at
  `http://127.0.0.1:5001/phase2` (port 5000 is occupied by the OpenCode VM/Docker backend).
  Phase 1 dashboard and Phase 2 public/user/admin pages load with no blocking console errors
  from Phase 2 assets.
- Admin login with mandatory TOTP MFA succeeded; all 20 admin sections rendered live backend
  data. Registration, admin approval, workload scoping, user login, admin-API denial for
  the scoped user, and logout were verified.
- Browser-found bugs fixed and regression-tested: absolute `/phase2` asset paths, CSRF
  header on state-changing requests, no `prompt()` flows, in-page MFA code field,
  `data` response wrapper normalization, registration without username, login by email,
  and sensitive-key redaction.
- Isolated accounts used: `browser_admin` / `browser-admin@example.test` and
  `browser-user` / `browser-user@example.test`; state is local and gitignored.
- Password recovery now has a real delivery implementation (`phase2/delivery.py`):
  SMTP with STARTTLS by default, implicit TLS optional, and plaintext transport rejected
  unless explicitly allowed. The recovery token is single-use, hashed at rest, expires,
  and revokes all sessions when used. Delivery failures fail closed: no token is issued
  or it is immediately revoked, and the API returns `503 delivery_unavailable` /
  `503 delivery_failed`. No delivery is simulated.
- Browser recovery pages are wired: `#recover` submits the email, `#reset-password?token=...`
  accepts the one-time token and a new password. The public
  `GET /api/auth/recovery-status` drives the button state.
- Browser re-check after the code change: recovery page reports
  "Recovery service is not configured for this deployment", button disabled with
  "Recovery unavailable", no console errors; `#reset-password` renders its form correctly.
- **Owner configuration is essential** to complete real delivery:
  `SCS_SMTP_HOST`, `SCS_SMTP_PORT`, `SCS_SMTP_FROM`, `SCS_PHASE2_RECOVERY_BASE_URL`,
  optionally `SCS_SMTP_USER`/`SCS_SMTP_PASSWORD` and `SCS_SMTP_SECURITY`. None are set in
  this environment, so no email was sent and no simulated success is claimed.

## 9. Regression results

Recent focused runs after the last code changes:

```text
python -m unittest tests.test_phase2_auth tests.test_phase2_api   -> Ran 38 tests, OK
python -m unittest tests.test_r2_scheduler                       -> Ran 14 tests, OK
node tests/frontend_phase2_check.js                              -> ALL CHECKS PASSED
python -m compileall -q security app phase2 website-phase2 tests -> exit 0
git diff --check                                                 -> exit 0
```

Prior full-suite run (before the last scheduler/auth/frontend corrections):

```text
Ran 326 tests, 321 passed, 3 failures, 2 errors
Failures/errors: Trivy DB DNS (2), scheduler timing (3)
```

Targeted regressions after the final changes (changed components only):

```text
python -m unittest tests.test_phase2_auth tests.test_phase2_delivery -> Ran 40 tests, OK
python -m unittest tests.test_security_gate.SecurityGateLogicTestCase -> Ran 15 tests, OK
node tests/frontend_phase2_check.js                                  -> ALL CHECKS PASSED
python -m compileall -q security app phase2 website-phase2 tests     -> exit 0
```

Final full-suite run after all corrections (default timeouts, no shortening flags):

```text
Ran 326 tests in 1373.838s
324 passed, 1 failure, 1 error
```

The two non-green tests from that historical run were
`test_real_scan_produces_valid_report_and_decision` and
`test_real_scan_does_not_accept_empty_json`. Both are **now passing** after the DB fix
(section 5). No other test failed in the historical run. The earlier scheduler timing
failures were resolved by caching the process start token and identity check in
`r2_archive/scheduler.py` — zero scheduler failures in the final suite, and the focused
scheduler suite passes 14/14. The full suite was not re-run after the targeted Trivy,
auth/delivery and API changes, per the instruction not to repeat the 324 passing tests.

Targeted verification after the vulnerability remediation (changed components only):

```text
python -m unittest tests.test_security_gate.SecurityGateLogicTestCase \
  tests.test_security_gate.SecurityGateIntegrationTestCase.test_real_scan_produces_valid_report_and_decision \
  tests.test_security_gate.SecurityGateIntegrationTestCase.test_real_scan_does_not_accept_empty_json
  -> Ran 19 tests in 13.400s, OK (no skips; real Docker scans)
```

Container compatibility checks for the new RCs:

```text
sandbox rc3:  uid=100(appuser), /health=200 {"status":"healthy"},
              /api/health=200 "api_version":"1.0.0-phase1-read-only", /phase2=404
management rc4: uid=100(appuser), /health={"status":"healthy"}, /phase2=200
content audits: 0 credential-pattern hits in either image
```

## 10. Security checks

- Secret scan: 100 files; two synthetic test fixtures flagged
  (`tests/test_ai_analysis.py`, `tests/test_security_gate.py`); no real credentials found.
- Auth state ACL audit: restrictive, verified after `-Apply` (section 3).
- R2 credential file ACL: current-user only.
- No credentials in image layers, history, or build args; no AWS introduced.

## 11. Required operator actions

1. **SMTP password recovery configuration (required).** Provide on the trusted management
   host/container only: `SCS_SMTP_HOST`, `SCS_SMTP_PORT`, `SCS_SMTP_FROM`,
   `SCS_PHASE2_RECOVERY_BASE_URL`, and if required `SCS_SMTP_USER`, `SCS_SMTP_PASSWORD`,
   `SCS_SMTP_SECURITY` (`starttls` default, `tls` optional). Plaintext transport remains
   rejected unless explicitly allowed. Recovery stays fail-closed until configured; a real
   delivery test must be performed after configuration.
2. **Controlled Windows restart verification (owner approval required).** After Docker
   Desktop is healthy, approve one controlled restart to verify logon startup tasks,
   backend recovery, R2 scheduler resumption, and stable URL availability. This pass could
   not complete that verification because Docker Desktop became unresponsive during closure.
3. **Final GitHub release approval (required).** Give one consolidated explicit approval
   before any commit, tag, merge, or push.

## 12. Deployment and rollback

Executed earlier (approved): patched the existing Deployment image to
`secure-container-sandbox:phase2-sandbox-rc1` and verified rollout.

Executed after owner approval and gate PASS: patched the Deployment to
`secure-container-sandbox:phase2-sandbox-rc4` and verified rollout (1/1 Ready).
Security context, probes, resources and ServiceAccount were unchanged. Full commands
and verification are in `docs/PHASE2_DEPLOYMENT_INSTRUCTIONS.md`. Intermediate RC3
was not deployed (gate BLOCK).

Rollback (not executed):

```bash
kubectl set image deployment/secure-container-sandbox -n secure-container-sandbox \
  sandbox-app=secure-container-sandbox:v5
kubectl rollout status deployment/secure-container-sandbox -n secure-container-sandbox --timeout=120s
```

## 13. Remaining blockers / limitations

1. **SMTP configured but real delivery blocked at SMTP EHLO stage** — `smtp.env` exists with
   restrictive ACLs; backend reports `configured=true,starttls`. Real recovery delivery to
   `naripeddim@gmail.com` failed with `503 delivery_failed`. Safe diagnosis: TCP/SMTP connect
   succeeded, server disconnected at first EHLO before STARTTLS/login/send (`SMTPServerDisconnected`);
   this is not a credential-stage failure. Owner must verify network/firewall/Gmail SMTP
   reachability from this host before changing credentials. No simulated email sent.
2. **Docker Desktop unresponsive in this environment during closure** — `docker info`/
   `kubectl` hung repeatedly; automatic startup scripts were hardened with bounded command
   timeouts, but end-to-end Docker/K8s/Falco auto-restore and controlled Windows restart
   verification could not be completed in this pass. This is an environment/runtime blocker,
   not a claim of permanent availability.
3. **GitHub release operations not executed** — no commit/tag/merge/push; awaiting one
   consolidated owner approval. GH CLI is not authenticated in this environment, so PR
   reconciliation is based on previously fetched/read-only analysis plus local branch state.

Resolved in this pass: R2 production credential verified post-revocation, fresh
upload/list/download SHA-256 PASS, `SecureContainerSandbox_R2Sync` recreated and observed
healthy (tick 10->15), and restrictive R2 ACL audit preserved.

## 14. Release readiness decision

**CONDITIONALLY READY WITH DOCUMENTED LIMITATIONS.** Core Phase 2 release candidates remain
gate-passing and deployed sandbox validation is preserved. R2 credential rotation/automatic
sync verified. Brevo HTTPS recovery delivery verified real (request-reset 200, recovery link
well-formed, reset 200, login with new password succeeded; cleanup done). Backend/websites
are accessible on stable local URLs with startup/watchdog/security-monitor tasks registered.
Remaining limitations: Kubernetes API instability/TLS timeouts observed under 8GB host RAM
pressure; full Falco/detector/response end-to-end auto-recovery after a clean approved
restart not fully verified in this pass. No fake results, simulated delivery, suppressed
findings, or security-weakening shortcuts were used. No GitHub release operations performed.

## 15. Final status addendum

The historical background full regression suite completed with exit code 1:
`Ran 326 tests in 1373.838s; 324 passed, 1 failure, 1 error` — both non-green tests were the
Trivy integration tests, now passing (section 5). It was not repeated after the targeted
changes, per the instruction to avoid re-running the 324 passing tests.

Final targeted verification in this closure pass:

```text
R2 post-revocation probe                        -> PASS (connection online)
R2 fresh upload/list/download SHA-256           -> PASS (production-verify-c77fa2baad7c528b5187e4ba)
R2 scheduler background cycles                  -> PASS (tick 10->15, healthy, last_error='')
R2 scheduler task                               -> Running (SecureContainerSandbox_R2Sync)
R2 credential ACL audit                         -> PASS (current user/SYSTEM/Admins only)
Startup/Watchdog tasks registered               -> SecureContainerSandbox_Startup Ready, Watchdog Ready
Desktop shortcuts                               -> Dashboard/SOC .url created
Backend listener (serve_backend.py, 127.0.0.1:5001) -> listening; /health returned 200 in watchdog/orchestrator logs
Docker/K8s auto-restore end-to-end              -> NOT VERIFIED (Docker Desktop unresponsive; docker/kubectl hung)
Controlled Windows restart acceptance           -> NOT VERIFIED (owner approval required; Docker not healthy)
SMTP config loaded/reported                     -> PASS (configured=true, starttls, restrictive ACLs)
SMTP real delivery/reset                        -> FAIL (503 delivery_failed; disconnect at EHLO before STARTTLS/login; not credential-stage)
```

No commit, tag, merge, or push was performed. No evidence was deleted; no cluster reset or
image deletion occurred. Rollback image `v5` and all previous images are preserved.

## 16. PR #31 / #32 / #33 reconciliation

- PR refs were fetched read-only into local remote-tracking refs; no merge, checkout or
  overwrite of the working tree occurred.
- PR #31 and PR #32 are older, divergent stage branches (merge base `906f423e`) whose
  test/website/response additions are already represented in this branch's Phase 2 work.
  No completed security functionality was found missing.
- PR #33 contains `trivy_network_options()` and the env aliases `SCS_TRIVY_DNS`,
  `SCS_TRIVY_DB_REPOSITORY`, `SCS_TRIVY_SKIP_DB_UPDATE`. Our gate implements equivalent
  DNS and alternative-registry behavior with stronger handling (validated argv, ordered
  official registries, persistent cache, freshness and digest verification, nanosecond
  timestamps). The PR #33 helper name and env aliases were added back for compatibility.
- PR #33 also resolves severity from an external `config/policy.json`. That was **not**
  adopted: this gate intentionally fixes the HIGH/CRITICAL threshold, and delegating it
  to a mutable file would weaken the fail-closed policy.
- All local Phase 2 changes (auth/MFA/RBAC, R2 archive, frontend, ACL tooling, Falco
  response validation) remain intact.

## 18. Post-restart verification (mobile hotspot, 2026-12-01 22:38:48 UTC+1 boot)

- Windows restarted (confirmed boot time 2026-12-01 22:38:48). Task Scheduler tasks present: `SecureContainerSandbox_R2Sync` Running, `SecureContainerSandbox_Watchdog` Running, `SecureContainerSandbox_Startup` Ready (ran at logon).
- Docker Desktop started after reboot and became responsive (`docker info` -> `29.9.3`). Kubernetes context `docker-desktop`; node was observed Ready earlier but `kubectl` experienced TLS handshake timeouts during later checks (API instability). Sandbox deployment `secure-container-sandbox` was observed `1/1` earlier in the pass; full post-restart K8s/Falco verification was limited by API flakiness.
- Backend: recovered after Docker came up; `http://127.0.0.1:5001/health`, `/dashboard`, `/phase2` return **200** (verified via urllib). Watchdog logs showed a failed recovery attempt when Docker was unavailable, then later recovery once Docker was up.
- R2 scheduler: task Running; scheduler state observed as `starting` with last healthy cycle recorded earlier (no new evidence uploaded in this check).
- SMTP retry on mobile hotspot (credentials unchanged): `smtp.env` configured with restrictive ACLs; `delivery_status` configured (starttls). Diagnostic shows **failure at EHLO stage** (`SMTPServerDisconnected` immediately after connect, before STARTTLS/login/send). TCP raw probe intermittently refused; smtplib connect sometimes succeeded then dropped at EHLO. This is **not a credential-stage failure**.

## 19. HTTPS-based email delivery alternative (assessment only, not implemented)

SMTP 587/465 is failing at EHLO before auth on both networks tested (original and mobile hotspot). An HTTPS-based provider (port 443) is a viable fallback because it avoids SMTP port filtering.

- **Options**: SendGrid, Mailgun, Resend, Brevo, or Gmail API (OAuth/service account) over HTTPS. All use TLS/443.
- **Security fit**: API key stored in same protected gitignored env file with restrictive ACLs; no secrets in logs/commits; keep fail-closed behavior; validate sender/domain; preserve token expiry/single-use/reset flow.
- **Trade-offs**: Adds external dependency and API key management; Gmail API would require OAuth/client setup (more complex, but no SMTP port). Transactional providers are simpler (single API key) but require domain/sender verification for best deliverability.
- **Recommendation (not implemented)**: If SMTP remains blocked, prefer a transactional HTTPS API with API key in protected env, minimal SDK or plain HTTPS request, and same fail-closed delivery contract. Do **not** weaken auth, token, or recovery controls.

## 20. Final image architecture assessment

A final targeted assessment was performed with separate experimental tags and the still
fresh persistent DB (40.29 h):

| Candidate | Threshold findings | Gate |
|---|---:|---|
| Debian 13 slim baseline (`phase2-sandbox-rc3`) | 56 HIGH | BLOCK |
| Distroless `python3-debian12:nonroot` | 2 CRITICAL + 119 HIGH | BLOCK (rejected) |
| Debian slim without kubectl | 53 HIGH | BLOCK |
| Alpine 3.24 + `apk upgrade` (sandbox) | 0 | **PASS** |
| Alpine 3.24 + `apk upgrade` (management) | 0 | **PASS** |

Full evidence, functionality checks and trade-offs:
`docs/reports/image_architecture_assessment.md`.

Conclusion: kubectl is not needed for management/response operations (only optional
read-only in-cluster introspection); distroless is unsuitable on this DB; Alpine with
supported `apk upgrade` is the only alternative that genuinely passes the unchanged gate
while preserving non-root UID/GID 100/101, health probes, Python dependency compatibility,
authentication, Phase 2 console, Falco integration and host-side response operations.

**FORMALLY ADOPTED and deployed after explicit owner approval.** The official Dockerfile
now uses the pinned Alpine base for both targets, no in-image kubectl, and pinned Python
dependencies. Final RCs are `phase2-sandbox-rc4` / `phase2-management-rc5`; the sandbox
was deployed to Docker Desktop Kubernetes after gate PASS. The optional `/api/sandbox`
diagnostic was preserved via the read-only ServiceAccount/Kubernetes API fallback and
verified in-cluster (`available=true`, all controls detected), so no 503 limitation
applies to the deployed workload. Deployment instructions and digests:
`docs/PHASE2_DEPLOYMENT_INSTRUCTIONS.md`. Previous images and rollback `v5` are preserved.

## 21. Operational blocker remediation pass (2026-12-01, no restart, no GitHub ops)

### Brevo HTTPS email delivery (verified)
- `phase2/delivery.py` supports `SCS_EMAIL_PROVIDER=auto|smtp|brevo`; SMTP retained as optional provider. Brevo uses HTTPS 443 (`https://api.brevo.com/v3/smtp/email`) with `ssl.create_default_context()` certificate verification enabled. No new dependencies.
- Fail-closed preserved; token expiry/hash/single-use/session invalidation unchanged in auth flow. No email delivery simulated.
- Secure configurator: `scripts/configure_brevo.ps1` (masked API key input, restrictive ACLs, gitignored `monitoring/phase2/email.env`). `scripts/serve_backend.py` loads `email.env` before app import.
- `phase2/api.py` notification status uses `delivery_status()` instead of SMTP-only env check.
- **Verified real delivery (2026-12-02)**: backend restarted, `GET /api/auth/recovery-status` -> `{"configured":true,"provider":"brevo","channel":"brevo_https","security":"https_tls","missing_settings":[],"base_url_present":true}`. Real `POST /api/auth/request-reset` to `naripeddim@gmail.com` returned 200; token row created; recovery link well-formed; `POST /api/auth/reset-password` returned 200; login with new password succeeded. Temp test user cleaned up. No secrets/tokens printed.
- **Brevo API key expiry (owner-provided, documented)**: expires **December 1, 2027**, or after **90 days of inactivity**. Renewal: rotate/create new restricted transactional key in Brevo, run `scripts/configure_brevo.ps1` locally, restart backend, verify `recovery-status` and one real recovery test.

### Kubernetes TLS handshake timeout root cause (evidence)
- `docker info` became responsive (29.9.3), but `docker stats` timed out and `kubectl` returned TLS handshake timeouts / connection refused intermittently. Node was observed Ready and sandbox 1/1 earlier; later API became unstable.
- Host RAM pressure: `TotalVisibleMemory 5.8GB, FreePhysicalMemory 0.7GB` on this laptop. `vmmemWSL` ~550MB observed; `.wslconfig` caps WSL at `memory=3GB, processors=6, swap=2GB`. Disk C: 114.7GB free.
- Unused kind clusters (`scs-control-plane`, `scs-worker`, `scs-clean-control-plane`) remain Exited/stopped. No cluster reset/volume deletion performed.
- Evidence-supported assessment: RAM pressure and Docker Desktop/K8s control-plane contention on 8GB host are likely contributors. No disruptive config change applied. If owner approves, close memory-heavy apps and consider a conservative `.wslconfig` tuning + approved WSL/Docker restart; do not reset K8s or delete volumes.

### Automatic security service persistence (implemented)
- `scripts/startup-orchestrator.ps1` starts backend before Docker/K8s waits so websites remain accessible during K8s outage.
- `scripts/security-monitor.ps1` added: bounded kubectl/Falco log fetch, existing `monitoring.detector` + `monitoring.response` on delta alerts only, lock file prevents duplicates/overlap, skips cleanly when K8s unavailable.
- `SecureContainerSandbox_SecurityMonitor` scheduled task registered (every 3 min, hidden, IgnoreNew, no credentials). Startup/watchdog ensure task exists.
- Websites verified 200 during K8s API instability. Backend/health do not depend on K8s readiness.

## 22. Final verification snapshot (2026-12-02)

```text
Brevo recovery-status                           -> configured=true, provider=brevo, channel=brevo_https, security=https_tls
Real Brevo recovery delivery/reset              -> PASS (request-reset 200, token created, link well-formed, reset 200, login new password OK)
Brevo token single-use/session invalidation     -> PASS (reuse invalid_token; sessions_remaining 0)
Websites                                        -> /health 200, /dashboard 200, /phase2 200
R2 scheduler task                               -> Ready (next run scheduled); scheduler.json present
Startup/Watchdog/SecurityMonitor tasks          -> Ready/registered
Docker/K8s                                      -> docker responsive earlier; kubectl API TLS timeout/intermittent instability under RAM pressure
Falco/detector/response end-to-end post-reboot  -> NOT FULLY VERIFIED (K8s API instability)
GitHub release operations                       -> NOT PERFORMED (explicit approval required)
```

**Remaining limitations**: K8s API instability on 8GB host; full Falco/detector/response auto-recovery needs a stable K8s session and, if owner approves, one controlled restart after memory-pressure mitigation. No credentials exposed, no evidence deleted, no security controls weakened, no simulated delivery.

## 23. Final operational closure pass (2026-12-02)

### Falco recovery
- Root cause: falcoctl-artifact-install stalled pulling `ghcr.io/falcosecurity/plugins/plugin/container:0.7.1`; after removing plugin from falcoctl install refs, Falco crashed with `Plugin requirement not satisfied, must load one of: container (>= 0.4.0)`.
- Evidence-supported fix (no hostPath): added init container `install-container-plugin` using official `docker.io/falcosecurity/falco:0.44.1` (`IfNotPresent`) to copy bundled `/usr/share/falco/plugins/libcontainer.so` into shared `/plugins`. Plugin SHA256 verified against official image: `FCB7B2702EF29492D92D562324CC342E31139A89E02313D15126A7A27C7D10D0`. Falco config restored to load container plugin. Falco DaemonSet reached **2/2 Running**.

### K8s/API and RAM
- `kubectl get --raw /readyz` returned `ok` (3 checks) after recovery; later intermittent TLS handshake timeouts recurred under RAM pressure. Host: 5.85GB visible, ~0.43-0.7GB free. Top consumers included unknown `updater.exe` (988MB, unidentifiable path/signature - left running per instruction) and Memory Compression. Docker Desktop restarted by operator/agent; node Ready; sandbox deployment 1/1.

### Controlled detector/response test (authorized)
- Real shell exec in sandbox produced Falco CRITICAL `Sandbox Shell Spawned`. Detector classified alert (delta logged). Response attempted `isolate_and_replace` but failed at isolate step with `Unable to connect to the server: net/http: TLS handshake timeout`; incident recorded as `response_failed`. No cluster reset/volume deletion; sandbox remained 1/1 Running.

### SecurityMonitor
- `SecureContainerSandbox_SecurityMonitor` runs every 3 min (IgnoreNew, lock file). Logs show clean skips when K8s unavailable and detector runs with `alert_log_growth=0` when available. No duplicate processing observed.

### Websites
- `/health`, `/dashboard`, `/phase2` returned 200 during verification.

### Final readiness verdict
**CONDITIONALLY READY FOR DEMO/PRESENTATION WITH OPERATOR AWARENESS; NOT FULLY UNATTENDED.** Email recovery (Brevo HTTPS) verified real including single-use token and session invalidation. R2 sync/scheduler verified. Websites and startup/watchdog/security-monitor tasks are in place. Falco recovered to 2/2 with official-image plugin fix. Remaining risk: 8GB host RAM pressure causes intermittent K8s API TLS timeouts, which can block automated response actions. No credentials exposed, no evidence deleted, no security controls weakened, no simulated delivery.

## 24. Final closure corrections - RC7 (2026-12-02 16:20+05:30)

### Watchdog recovery (Task 1)
- **Observed failure:** `SecureContainerSandbox_Watchdog` LastTaskResult `2147946720` (0x800710E0) on runs with no new log entries; prior 16:03 run logged docker unavailable and recovered backend at 16:04:59. Manual direct script run also recovered backend. Root cause hardened: early `Get-Command python -ErrorAction Stop` outside try and backend recovery ordered after docker/R2/kubectl checks could allow early termination or delayed recovery.
- **Fix:** `scripts/service-watchdog.ps1` - robust Python discovery (no fatal early Get-Command), backend health/recovery moved first, Docker/K8s/R2/Falco checks wrapped in best-effort try/catch with bounded timeouts, lock/log rotation/duplicate-start prevention preserved. Backend recovery no longer depends on Docker/K8s availability.
- **Controlled test (observed):** stopped listener PID 40024, `/health` returned DOWN; ran watchdog script as task action; log recorded `2026-12-02T16:14:20 backend recovered`; `/health=200`, `/phase2=200`, `/dashboard=200`. Docker unavailable logged but did not block recovery.

### Build context protection (Task 2)
- Added explicit `monitoring/evidence/` to `.dockerignore`. Verified exclusions present: `.env*` (example kept), `.auth-key`, `monitoring/r2/r2.env`, r2 ledger/scheduler/tmp, `monitoring/phase2/` (auth DB/keys/state), `security/reports/`, generated monitoring artifacts, `.git/`, nested `Final Year Project - Phase2/`. No local evidence or remote R2 objects deleted.

### RC7 management image (Task 3)
- **Built:** `secure-container-sandbox:phase2-management-rc7`
- **Digest:** `sha256:b48fab3af8b283f3091e11c9bee732bea63adcd7fb62063a251ca3bd85bfb97f` (image ID same)
- **Trivy gate:** PASS - 0 CRITICAL, 0 HIGH, 0 total findings (threshold CRITICAL,HIGH). Trivy 0.76.2. Scan completed 2026-12-02T16:19:54+05:30 (local). Report copied to `security/vulnerability-report-management-rc7.json`; gate also wrote `security/reports/vulnerability-report.json` (legacy path overwritten by gate output - disclosed).
- **Content verification:** contains RBAC workload-scoping (`_scope_workload_items`) in `phase2/api.py`, extended FIM patterns including `website-phase2/script.js` in `phase2/enhancements.py`, and rc7 report-selection candidate. Excludes `.env`, `monitoring/r2/r2.env`, `monitoring/phase2/auth.sqlite3`, `monitoring/phase2/.auth-key`, `monitoring/evidence/`.
- **Report selection updated:** `phase2/api.py` and `phase2/enhancements.py` prefer `security/vulnerability-report-management-rc7.json` after sandbox rc4; historical rc4/rc5/legacy preserved.
- **Preserved images:** rc4/rc5/rc6 and rollback `secure-container-sandbox:v5` not removed.

### Readiness
- Conditionally ready for controlled release review. Remaining limitations: cosign/image signing unavailable; AI provider/degraded fallback not fully E2E exercised; RBAC not full endpoint matrix; K8s intermittent timeouts on constrained host; watchdog task-scheduler 0x800710E0 observed on manual trigger but direct script recovery verified and hardened. No credentials/config/R2/Brevo/K8s security changes. No commit/push/tag/publish.

## 25. Final closure cycle (2026-12-02 18:45+05:30) - RC8

### Current baseline
- Branch `release/v2.0.0-phase2-rc`, RC8 `sha256:ce103e6552c48ba3ad3c3c429ce5a4deb9acaf91a7a1af0b1a80bf1c422d471b`, Trivy PASS 0C/0H/0 total (0.76.2, 2026-12-02T17:17:22+05:30). RC4/RC5/RC6/RC7/v5 preserved.
- Backend `/health` 200 at check; Docker/K8s API experienced TLS handshake timeout during this check (host memory pressure). Prior verified: node Ready, sandbox 1/1 Running, falco 2/2 Running.

### Scheduled-task optimization (owner-authorized diagnostics)
- Task Scheduler Operational log enabled by admin. Events 100/107/129/200 confirm PowerShell launches; event 322 confirms duplicate-rejection for overlapping instances. No Defender/application crash events matched.
- 0xC000013A cause remains **unconfirmed** (intermittent; direct script runs pass). 0x800710E0 observed alongside overlap/long-running instances.
- Backups: `logs/task-backups/2026-12-02-pre-opt/*.xml`.
- Applied low-resource staggered profile: Watchdog PT5M, Security Monitor PT5M, R2 PT10M, all PT30M, IgnoreNew preserved, staggered starts. Startup unchanged.
- Observed post-change: Watchdog 18:41:15 ran 11s, exit 3221225786 (0xC000013A). Security Monitor instance 18:39:15 still running at 18:45 check (low CPU/3MB WS), causing 322/0x800710E0 at 18:43:15. R2 next 18:45:15. **Three consecutive successful automatic executions per periodic task NOT verified.**

### R2 reconciliation
- Ledger/status: 29 objects, 28 verified, 1 pending, 0 failed, 28 uploaded. Pending is git-tracked `docs/reports/final_phase2_release_validation.md` excluded by policy. No evidence deleted; no manual sync triggered while active.

### Limitations
- Intermittent Docker/K8s TLS timeout under 8GB host memory pressure. No disruptive restart performed.
- Task Scheduler 0xC000013A unconfirmed; Security Monitor long-running instance observed; unattended reliability not claimed.
- Full browser E2E, AI degraded fallback, full RBAC matrix, and image signing/cosign remain limited/unverified.
- No commit/push/tag/merge/publish.
