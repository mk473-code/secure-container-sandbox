# Website ↔ Backend Integration Plan (Secure Container Sandbox)

> Status: **Planning document only — no code has been changed.**
> Scope: expose the existing, working Modules 1–7 through a secure API layer so the
> S3-hosted frontend (`website/`) can drive a real dashboard. This plan does **not**
> modify any security module, does not replace any backend logic with mocks, and
> explicitly preserves the existing enforcement and AI boundaries.

---

## 1. Current Architecture (as inspected)

### Repository layout

```
app/                 # Flask application (Module 1) — app/app.py
security/            # Module 2 — Trivy scan + security gate (security/gate.py)
                     #   + generated security/reports/vulnerability-report.json
k8s/                 # Module 3 — Kubernetes manifests (namespace/deployment/service)
monitoring/          # Modules 4–6
  detector.py        #   Module 4 — Falco event classifier (detection-only)
  response.py        #   Module 5 — deterministic automated response
  falco-rules/       #   Falco rule definitions (sandbox-rules.yaml)
  falco-values.yaml  #   Falco Helm values
  alerts/            #   alert-log.jsonl (generated)
  incidents/         #   incident-log.jsonl (generated, Module 5 audit trail)
  analysis/          #   analysis-log.jsonl (generated, Module 7 output)
  aws/               #   Module 6 — .env.example, iam-policy.json, README
ai/                  # Module 7 — advisory-only analysis
  analysis.py        #   orchestration (run_analysis, providers, fallback)
  provider.py        #   Provider interface
  prompts.py         #   prompt assembly
  schemas.py         #   incident loading/filtering, record validation
  providers/         #   local_ollama.py, local_rulebased.py
scripts/             # scan-image.sh/.ps1, verify-sandbox.sh, demo-runtime-detection.sh,
                     #   demo-automated-response.sh, analyze.sh/.ps1, sync-to-aws.sh/.ps1
website/             # Static showcase (index.html, style.css, script.js) — S3 hosted
tests/               # 83 unittest tests (test_app, test_security_gate, test_detector,
                     #   test_response, test_ai_analysis)
docs/                # architecture, reports, ppt
```


### Module inventory and enforcement boundary

| # | Module | Implementation | Nature |
|---|--------|----------------|--------|
| 1 | Containerization | `Dockerfile` (non-root `appuser`), Flask app `app/app.py` (`/`, `/health`) | Base image |
| 2 | Vulnerability Shield | `security/gate.py` — Trivy via `aquasec/trivy` docker run, hard-coded `VULNERABILITY_SEVERITY_THRESHOLD = ["CRITICAL","HIGH"]`, `evaluate_report()`, `run_trivy_scan()`, saves `security/reports/vulnerability-report.json` | **Deterministic enforcement** |
| 3 | Secure Sandbox | `k8s/namespace.yaml` (Pod Security `restricted`), `k8s/deployment.yaml` (non-root UID 100, no privilege escalation, caps drop ALL, read-only rootfs, seccomp RuntimeDefault, resource limits), `k8s/service.yaml`; `scripts/verify-sandbox.sh` verifies controls | **Deterministic enforcement** |
| 4 | Runtime Protection | `monitoring/detector.py` — parses Falco JSON on stdin, `SANDBOX_RULES` classification (CRITICAL/WARNING), writes `monitoring/alerts/alert-log.jsonl`; Falco deployed via `monitoring/falco-values.yaml` + `falco-rules/sandbox-rules.yaml` | Detection-only |
| 5 | Automated Response | `monitoring/response.py` — deterministic policy: CRITICAL/ERROR → isolate (scale 0) → replace (scale 1) → verify (rollout + `/health` + Module 3 security controls). Hard scoping: only `deployment/secure-container-sandbox` in namespace `secure-container-sandbox`. `--dry-run` plans without executing. Appends to `monitoring/incidents/incident-log.jsonl` | **Deterministic enforcement (authoritative)** |
| 6 | AWS Archival | `scripts/sync-to-aws.sh` / `.ps1` — uploads incident log, analysis log, and `docs/reports/*.md` to S3 (`aws s3 cp ... --sse AES256`), mirrors a JSON summary to CloudWatch Logs. Config from `monitoring/aws/.env` (`AWS_BUCKET`, `AWS_REGION`, `AWS_PROFILE`, `AWS_LOG_GROUP`). Least-privilege IAM: `monitoring/aws/iam-policy.json` (S3 Put/Get/List on one bucket; CloudWatch Logs create/stream/put/describe/get on one log group). `--dry-run` = zero AWS calls | Archival/observability only |
| 7 | AI Advisory | `ai/analysis.py` (`run_analysis`, `analyze_incidents`, provider fallback), `ai/schemas.py` (loads incidents, `rule_based_analysis`, record validation), providers: `local_rulebased.py` (deterministic fallback), `local_ollama.py`. Read-only: imports no kubectl, writes only analysis logs/reports | **Advisory-only — never enforces** |

### Data artifacts (source of truth for a dashboard)

| Artifact | Producer | Notes |
|---|---|---|
| `security/reports/vulnerability-report.json` | Module 2 gate | Trivy JSON + gate evaluation |
| `monitoring/alerts/alert-log.jsonl` | Module 4 detector | JSON-lines alerts |
| `monitoring/incidents/incident-log.jsonl` | Module 5 response | Full incident audit (steps, verification) |
| `monitoring/analysis/analysis-log.jsonl` | Module 7 AI | Advisory records (validated by schema) |
| `docs/reports/*.md` | Module 7 AI | Human-readable Markdown reports |
| Live cluster state | Module 3 deployment | `kubectl`-reachable only from the machine holding kubeconfig |

### Architectural invariants that must survive integration

1. Modules 1–5 are the **authoritative enforcement path**. Module 5's
   deterministic policy is the only thing that isolates/replaces workloads.
2. Module 7 AI is **read-only advisory**. It must never call kubectl, never
   gate/ungate an image, and never trigger or suppress a response.
3. AWS (Module 6) is archival/observability only, outside the decision path.
4. Secrets never live in code; `monitoring/aws/.env` and `ai/.secrets/` are
   gitignored; credentials reach AWS only via CLI profile/env.
5. Dry-run support exists throughout and must remain available.


---

## 2. Existing Functions/Scripts That Can Be Exposed Through an API

The Flask app (`app/app.py`) already has an application factory (`create_app()`).
A new API **blueprint** can be registered there without touching existing logic.
Each existing function/script maps to a thin wrapper that invokes it as-is:

| Existing capability | Function / script | Proposed API exposure |
|---|---|---|
| Service identity | `app/index()` | `GET /api/status` (already-safe metadata) |
| Health probe | `app/health()` | `GET /api/health` (wraps existing endpoint) |
| Trivy scan + gate | `security.gate.run_trivy_scan()`, `security.gate.evaluate_report()`; or subprocess `scripts/scan-image.sh` | `GET /api/security/scan` (read latest report) and `POST /api/security/scan` (trigger a real scan; long-running) |
| Sandbox verification | `scripts/verify-sandbox.sh` (read-only kubectl checks) | `GET /api/sandbox/verify` |
| Cluster state | `kubectl get ...` (read-only) | `GET /api/sandbox/status` (namespace/deploy/pod/health) |
| Recent alerts | read `monitoring/alerts/alert-log.jsonl` | `GET /api/alerts?limit=&severity=` |
| Incident audit log | read `monitoring/incidents/incident-log.jsonl` | `GET /api/incidents?limit=&severity=` |
| Run response (deterministic) | `monitoring.response.execute_response()` via `python -m monitoring.response` (supports `--dry-run`, `--alert-file`) | `POST /api/response/execute` (**guarded** — see §5) |
| AI advisory analysis | `ai.analysis.run_analysis()` via `scripts/analyze.sh` | `GET /api/ai/analysis` (read log), `POST /api/ai/analyze` (advisory only) |
| Latest advisory reports | read `docs/reports/analysis-*.md` / analysis log | `GET /api/ai/reports` |
| AWS archival sync | `scripts/sync-to-aws.sh` (server-side, credentials server-side) | `POST /api/aws/sync` (server executes; browser never touches AWS) |
| AWS/CloudWatch observability | CloudWatch Logs `GetLogEvents` via the existing IAM policy, executed **server-side** | `GET /api/aws/logs` (optional; server proxies) |
| Demo scenarios (frontend) | `website/script.js` `SCENARIOS` | Optional: `GET /api/demo/scenarios` so the demo stays frontend-simulated but data-driven; explicitly labeled simulation |

**Important:** the API layer must only *invoke* existing modules (importing
`security.gate`, `ai.analysis`, running `monitoring/response.py` as a
subprocess). It must not reimplement, fork, or weaken any policy logic.


---

## 3. Required API Endpoints

Recommended blueprint: `app/api.py`, registered in `create_app()`.

### Read-only (safe by default)

| Method | Endpoint | Backend source | Purpose |
|---|---|---|---|
| GET | `/api/health` | `app/health()` | Liveness for the dashboard |
| GET | `/api/status` | metadata + module registry | Which modules are present/complete |
| GET | `/api/security/scan` | `security/reports/vulnerability-report.json` | Latest gate result (pass/fail, severities, CVEs) |
| GET | `/api/sandbox/status` | `kubectl get` (read-only) | Deployment/pod state + security-context snapshot |
| GET | `/api/sandbox/verify` | `verify-sandbox.sh` | Module 3 control verification results |
| GET | `/api/alerts` | `monitoring/alerts/alert-log.jsonl` | Detection feed (Module 4) |
| GET | `/api/incidents` | `monitoring/incidents/incident-log.jsonl` | Response audit trail (Module 5) |
| GET | `/api/ai/analysis` | `monitoring/analysis/analysis-log.jsonl` | Advisory records (Module 7) |
| GET | `/api/ai/reports` | `docs/reports/*.md` | Latest advisory reports |
| GET | `/api/aws/logs` | CloudWatch via server-side boto3/CLI | Mirrored summaries (optional phase 2) |

### Actions (mutating; must be authenticated and rate-limited)

| Method | Endpoint | Backend invocation | Safeguards |
|---|---|---|---|
| POST | `/api/security/scan` | `security/gate.py` CLI (subprocess) | Restrict `--image` to an allow-list; async job + polling (scan is slow) |
| POST | `/api/response/execute` | `python -m monitoring.response --alert-file <f> [--dry-run]` | Admin-only; default `dry_run=true`; alert payload validated against `SANDBOX_RULES`; Module 5 keeps hard scoping and dry-run. **The endpoint triggers Module 5's own deterministic code — it never substitutes a decision of its own.** |
| POST | `/api/ai/analyze` | `python -m ai.analysis` | Advisory-only; result is stored and returned as advisory; no enforcement side effects (enforced by the module itself) |
| POST | `/api/aws/sync` | `scripts/sync-to-aws.sh` | Server-side only; optionally force `--dry-run` in non-admin mode |

### Concurrency/ops notes

- Trivy scans and response runs can take minutes → run as background jobs with
  a job-id + `GET /api/jobs/<id>` polling pattern (or SSE), so HTTP requests
  don't time out.
- All endpoints return JSON with a consistent envelope
  (`{"ok": true, "data": ..., "error": ...}`).
- Add `GET /api/audit` later if a unified view of alerts + incidents + analyses
  is wanted for the dashboard timeline.

---

## 4. How the S3-Hosted Frontend Communicates with the Backend

The website is plain static files (HTML/CSS/vanilla JS) served from S3. To talk
to a backend, the backend must live on a different origin, so:

### Option A — Backend behind a reverse proxy with HTTPS + CORS (recommended)

- Run the Flask API (gunicorn behind Nginx, or on a small VM/container host,
  e.g. the same machine that has Docker + kubectl + kubeconfig).
- Terminate TLS (Let's Encrypt via the reverse proxy).
- Send CORS headers allowing only the S3 website origin
  (`https://<bucket>.s3.<region>.amazonaws.com` or the custom domain):
  `Access-Control-Allow-Origin: https://<website-origin>`,
  `Access-Control-Allow-Methods: GET, POST, OPTIONS`,
  `Access-Control-Allow-Headers: Content-Type, Authorization`.
- Frontend calls `fetch(API_BASE + "/api/...", { headers: { Authorization: "Bearer <token>" } })`
  where `API_BASE` is injected at page load (e.g. from `config.js` or a
  `<meta name="api-base">` tag) so the static site stays configurable.

### Option B — CloudFront + API Gateway/ALB (production-grade)

- CloudFront in front of both S3 (site) and an ALB/API Gateway (API), giving a
  single origin, path-based routing (`/api/*` → backend), and automatic TLS.
- This removes CORS entirely (same-origin) but adds AWS services beyond the
  Module 6 archival scope — acceptable because it is delivery plumbing, not
  enforcement, but it should be documented as an architectural addition.

### Option C — Same-origin serving (development only)

- Serve `website/` from the Flask app (or `kubectl port-forward`) for local
  development. Not suitable for the public S3 showcase.

For this project, **Option A** is the pragmatic recommendation: it keeps AWS
usage consistent with Module 6's "archival only" boundary, and the only new
infrastructure is the host running the existing modules plus a proxy.

Authentication for the dashboard (see §5): a single shared admin token (or
JWT) issued out-of-band, sent as `Authorization: Bearer ...`. Read-only
endpoints may be left token-protected too if the site is public.


---

## 5. Security Risks of Exposing the Backend

Exposing the module host through an API is the highest-risk change in this
project. Enumerated risks and required mitigations:

| # | Risk | Why it matters here | Mitigation |
|---|---|---|---|
| 1 | **Unauthenticated response triggering** | `POST /api/response/execute` scales Deployments — an attacker could kill the workload or attempt to smuggle crafted "alerts" | Strong auth (admin token/JWT), default `dry_run=true`, and never let the API *decide* — it only feeds validated alerts into Module 5, whose hard scoping + known-rule requirement stays intact |
| 2 | **Command injection via CLI wrappers** | Endpoints shell out (`gate.py`, `verify-sandbox.sh`, `sync-to-aws.sh`) | Never interpolate user input into shell strings; use argv arrays (`subprocess.run([...])` with `shell=False`); validate/allow-list image names; fixed script paths |
| 3 | **Arbitrary image scan abuse** | `POST /api/security/scan` with `--image` could pull hostile or huge images | Allow-list images (e.g. `secure-container-sandbox:*`), cap scan duration, run as a queued job |
| 4 | **Kubeconfig / Docker socket exposure** | The API host holds cluster admin credentials | API process runs as a dedicated low-privilege user; bind the API to localhost/VPN or behind the proxy only |
| 5 | **Log/JSONL information disclosure** | Incident and analysis logs may contain sensitive event details | Auth-protect read endpoints; redact fields if needed; rate-limit |
| 6 | **CORS misconfiguration** | `*` origin + credentials = cross-site abuse | Exact origin allow-list; no `Access-Control-Allow-Origin: *` on authenticated endpoints |
| 7 | **CSRF on state-changing POSTs** | Browser-based victim could be tricked | Require `Authorization` header (not cookies) + `Content-Type: application/json`; consider a CSRF token if cookie auth is ever added |
| 8 | **DoS / resource exhaustion** | Trivy and response runs are expensive | Rate limiting (per-IP and per-token), job queue with concurrency 1 for cluster-touching operations |
| 9 | **AI endpoint misuse** | Someone could spam Ollama analysis or treat AI output as authority | Rate-limit; every AI response is labeled `"advisory": true` in the API contract; no AI → enforcement path exists |
| 10 | **Supply-chain / dependency risk** | Adding Flask extensions increases surface | Keep dependencies minimal (Flask already present; prefer stdlib + existing modules) |


---

## 6. How to Avoid Exposing AWS Credentials to the Browser

This is a hard rule: **the browser must never see, hold, or be able to derive
any AWS credential.**

1. **All AWS calls stay server-side.** The frontend only ever calls
   `POST /api/aws/sync` or `GET /api/aws/logs` on our Flask backend. The backend
   executes the existing `scripts/sync-to-aws.sh` (which reads
   `monitoring/aws/.env` / AWS profile locally) or boto3 using the same local
   credential chain. The browser receives only JSON results.
2. **Never embed keys in `website/` files.** No `AWS_ACCESS_KEY_ID`, secrets,
   session tokens, or signing logic in `index.html`/`script.js`. The S3 bucket
   is publicly readable content-delivery only — anything in it is public.
3. **Never sign S3 requests in the browser.** Do not generate SigV4 signatures
   client-side (that requires shipping the secret key). If a file must be
   fetched from S3, the backend either proxies it or issues a short-lived
   presigned GET **server-side**.
4. **Use the existing least-privilege IAM user/role.** The policy in
   `monitoring/aws/iam-policy.json` already scopes to one bucket and one log
   group. Optionally tighten it further (e.g. `s3:GetObject` only on
   `reports/*` if the API only reads reports).
5. **Prefer an IAM role over static keys** if the API runs on EC2 (instance
   profile) — then no long-lived key exists anywhere to leak.
6. **Keep `.env` server-side and gitignored**, as it already is
   (`monitoring/aws/.env` is excluded from version control; the repo only holds
   `.env.example`).
7. **CORS does not protect secrets.** CORS is browser-enforced only; it is not
   an authentication or secrecy mechanism — hence server-side execution is the
   actual control.

---

## 7. How the Website Dashboard Can Interact with the Real Modules

Dashboard sections and their real data sources (no mocks):

| Dashboard view | Live data source | Module |
|---|---|---|
| **Overview / status tiles** | `GET /api/status`, `GET /api/health` | 1 |
| **Image security panel** — gate pass/fail, CVE counts by severity, CVE table | `GET /api/security/scan`; button "Run scan" → `POST /api/security/scan` + job polling | 2 |
| **Sandbox panel** — pod status, security-context checklist (the same items `verify-sandbox.sh` checks) | `GET /api/sandbox/status`, `GET /api/sandbox/verify` | 3 |
| **Detection feed** — live/tail of alerts with severity badges | `GET /api/alerts` (poll every ~5 s, or SSE) | 4 |
| **Response panel** — incident timeline with per-step results (isolate/replace/rollout/health/security-verification) | `GET /api/incidents`; optional admin-only "Run response (dry-run)" → `POST /api/response/execute` | 5 (Module 5's own deterministic code performs any action) |
| **Archival panel** — last sync time, artifact counts, CloudWatch summary | `POST /api/aws/sync` (server-side), `GET /api/aws/logs` | 6 |
| **AI advisory panel** — analysis records (summary, threat classification, recommendations) rendered with a persistent "ADVISORY ONLY — no enforcement" label | `GET /api/ai/analysis`, `GET /api/ai/reports`; optional `POST /api/ai/analyze` | 7 |
| **Demo console** (existing) | Stays frontend-simulated and clearly labeled, or optionally reads `GET /api/demo/scenarios` | — |


### Contract-level guarantees the dashboard must reflect

1. **Module 5 remains authoritative.** The dashboard can *display* incidents and
   can *request* a Module 5 run, but the request is only ever translated into
   input for `monitoring/response.py`, which keeps its own deterministic policy,
   hard workload scoping, known-rule requirement, and dry-run mode. The
   dashboard/API cannot invent a different action.
2. **Module 7 stays advisory.** Every AI record returned by the API carries
   `advisory: true` semantics; the UI never presents AI output as a decision,
   and no API path exists that turns AI output into an enforcement action.
3. **Real data only.** Alerts, incidents, analyses, and scan results come from
   the actual JSONL/JSON artifacts produced by the existing modules. The current
   hardcoded `SCENARIOS` demo remains explicitly labeled as simulation.

---

## 8. Recommended Implementation Order

1. **Phase 0 — Preconditions (no code)**
   Confirm runtime host: a machine/VM with Docker, kubectl + kubeconfig, Falco
   deployed, AWS CLI profile configured. Decide TLS/reverse-proxy setup and the
   public API origin. Decide auth mechanism (shared admin token vs JWT).

2. **Phase 1 — Read-only API surface (safe first)**
   Create `app/api.py` blueprint with the GET endpoints: `/api/health`,
   `/api/status`, `/api/security/scan` (read report file), `/api/incidents`,
   `/api/alerts`, `/api/ai/analysis`. Register in `create_app()`. No mutation,
   no subprocess beyond existing read scripts. Add unit tests mirroring the
   `tests/test_app.py` style.

3. **Phase 2 — Sandbox status (Module 3 visibility)**
   `GET /api/sandbox/status` + `/api/sandbox/verify` wrapping read-only
   `kubectl`/`verify-sandbox.sh` with argv-array subprocess and timeouts.

4. **Phase 3 — Frontend wiring (read-only dashboard)**
   Add a dashboard section to `website/` that polls the read-only endpoints and
   renders alerts, incidents, scans, sandbox state, and AI advisory records with
   the "advisory only" label. API base injected via config. This phase touches
   only presentation; no backend behavior changes.

5. **Phase 4 — Background jobs + scan trigger**
   Add the job queue and `POST /api/security/scan` (allow-listed image,
   subprocess to `security/gate.py`, job polling), plus `POST /api/ai/analyze`
   (advisory-only invocation of the existing `ai.analysis` entry point).

6. **Phase 5 — Guarded response trigger (Module 5, admin-only)**
   `POST /api/response/execute` — authenticated admin, default dry-run, input
   validated against Module 4's `SANDBOX_RULES`, executed via
   `python -m monitoring.response`. The endpoint only feeds alerts into
   Module 5's existing deterministic implementation; it adds no policy of its
   own. Test with `--dry-run` and the existing mocked-kubectl test pattern.

7. **Phase 6 — AWS observability endpoints**
   `POST /api/aws/sync` (server-side execution of the existing sync script) and
   optional `GET /api/aws/logs` via server-side CloudWatch reads using the
   existing least-privilege IAM policy. Verify no credential ever reaches a
   response body or the frontend.

8. **Phase 7 — Hardening & deployment**
   Auth on all mutating endpoints, rate limiting, CORS exact-origin, HTTPS via
   reverse proxy, structured logging of API access, run the full test suite
   (`PYTHONPATH=. python -m unittest discover -s tests`) plus new API tests,
   and update README/docs.

Each phase keeps the previous behavior intact: at every step, Modules 1–5
enforcement, Module 6 archival, and Module 7 advisory boundaries are unchanged,
and the full existing test suite must still pass.
---

## 9. Phase 1 Implementation Status (Read-Only Dashboard API)

> **Implemented and tested.** Only the read-only API surface from Phase 1 is
> built. Phases 2 (sandbox status, partially included), 3–7 are not yet done:
> there is **no** response triggering, **no** scan trigger, **no** AI endpoint,
> and **no** AWS operation endpoint.

### Files created / modified

| File | Change |
|---|---|
| `app/api.py` | **Created** — the read-only API blueprint (7 endpoints + helpers). |
| `app/app.py` | **Modified** — imports `app.api` and registers the blueprint via `register_api(app)` inside `create_app()`. The existing `/` and `/health` endpoints are untouched. |
| `tests/test_api.py` | **Created** — 22 `unittest` tests covering every endpoint. |
| `docs/WEBSITE_INTEGRATION_PLAN.md` | Modified (this section). |

No Module 1–7 implementation file (`security/`, `monitoring/`, `ai/`, `k8s/`,
`scripts/`) was changed or rewritten.

### Endpoints implemented

| Method | Endpoint | Read-only source | Notes |
|---|---|---|---|
| GET | `/api/health` | self | service/health/version |
| GET | `/api/modules` | project files + live sandbox check | presence-based; never claims "running" without proof |
| GET | `/api/sandbox` | read-only `kubectl get` (namespace/deployment/pods) + local `/health` probe | returns **503** when the cluster is unreachable; never exposes kubeconfig |
| GET | `/api/detections` | `monitoring/alerts/alert-log.jsonl` | supports `?limit=` (≤200) and `?severity=` |
| GET | `/api/incidents` | `monitoring/incidents/incident-log.jsonl` | **read-only**; never triggers Module 5 |
| GET | `/api/aws/status` | `monitoring/aws/.env` **presence only** + local AWS CLI check | never returns credentials or values |
| GET | `/api/config` | safe constants + capability flags | explicitly excludes all secrets |

### How to start the API locally

```bash
# from the project root
python -m venv .venv            # if not already created
.\.venv\Scripts\Activate.ps1    # Windows (git bash: source .venv/bin/activate)
pip install -r requirements.txt # Flask is the only dependency

python app/app.py              # app.py adds the project root to sys.path itself
# then visit http://127.0.0.1:5000/api/health
```

> **Note:** `python app/app.py` runs Flask's **development** server, which is
> for local testing only. For any deployment, run the same app behind an
> HTTPS reverse proxy with a production WSGI server (e.g. `gunicorn`) and
> set `SCS_CORS_ORIGINS`. **Debug mode is disabled by default.**

### Example responses

`GET /api/health`
```json
{ "ok": true, "service": "Secure Container Sandbox",
  "status": "healthy", "api_version": "1.0.0-phase1-read-only" }
```

`GET /api/config`
```json
{ "ok": true, "service": "Secure Container Sandbox",
  "phase": "1 (read-only)", "limits": {"default": 50, "max": 200},
  "capabilities": { "read_status": true, "trigger_response": false,
                    "trigger_scan": false, "trigger_ai": false,
                    "aws_operations": false },
  "boundaries": { "module5": "...not triggerable via this API",
                  "module7": "advisory-only; not exposed by this API yet",
                  "secrets": "no credentials, tokens, or kubeconfig are ever returned" } }
```

`GET /api/detections?limit=1`
```json
{ "ok": true, "log": "alert-log", "available": true, "count": 1,
  "skipped_invalid": 0, "limit": 1,
  "records": [ { "time": "...", "rule": "Sandbox Shell Spawned",
                 "severity": "CRITICAL", "container": "secure-container-sandbox" } ] }
```

`GET /api/sandbox` (when the cluster is unreachable)
```json
{ "ok": true, "available": false, "reason": "cluster_unreachable",
  "namespace": "secure-container-sandbox",
  "deployment": "secure-container-sandbox" }
```
HTTP status `503`.

### Security considerations (enforced in this phase)

- **No mutating endpoints.** Response, scan, and AI are all
  `capabilities: false`. Module 5's deterministic policy and Module 7's
  advisory-only rule are untouched.
- **No secrets returned.** `/api/aws/status` reports only booleans about
  which of `AWS_BUCKET`/`AWS_REGION`/`AWS_PROFILE`/`AWS_LOG_GROUP`/
  `AWS_SYNC_DRY_RUN` are set; `.env` **values** are parsed and discarded.
  `/api/config` and every response are verified by tests to contain no
  AWS keys, tokens, kubeconfig paths, or env dumps.
- **Query validation.** `limit` (1–200) and `severity` (a fixed set) are
  validated; anything else returns `400`.
- **Malformed JSONL handled.** Non-JSON/invalid lines are counted
  (`skipped_invalid`) and skipped; a missing log returns `available: false`
  with an empty list rather than an error.
- **No shell interpolation.** kubectl and subprocess calls use argv lists
  (`shell=False` semantics) with fixed values and timeouts; user input is
  never concatenated into a command string.
- **CORS exact-origin, off by default.** Enabled only via the
  `SCS_CORS_ORIGINS` environment variable (comma-separated exact origins);
  requests from any other origin receive no CORS headers. Never `*`.
- **Path discipline.** Filesystem paths are never returned verbatim; only
  safe namespace/deployment identifiers are surfaced.

---

## 10. Phase 7 — Hardening & Deployment (Implemented)

> Status: **Implemented and tested.** Builds on the read-only surface plus the
> Phase 6 AWS observability endpoints, adding authentication, rate limiting,
> exact-origin CORS, and structured access logging. No Module 1–7
> implementation file (`security/`, `monitoring/`, `ai/`, `k8s/`, `scripts/`)
> was modified.

### Controls added (all in `app/api.py`)

| Control | Behaviour | Env configuration | Prevention |
|---|---|---|---|
| **Authentication** | `POST /api/security/scan` and `POST /api/aws/sync` require `Authorization: Bearer <token>`. Constant-time compare (`hmac.compare_digest`). Fail-closed when unconfigured. | `SCS_ADMIN_TOKEN` (fail-closed → `503`; missing/wrong token → `401`) | Threat #1 response/scan/sync abuse, #7 CSRF on POSTs |
| **Rate limiting** | Fixed-window buckets, keyed by token when authenticated else by IP; `429` when exceeded | `SCS_RATE_LIMIT_ENABLED`, `SCS_RATE_LIMIT_READS` (1000), `SCS_RATE_LIMIT_WRITES` (300) | Threat #8 DoS / resource exhaustion, #9 API misuse |
| **Exact-origin CORS** | `OPTIONS` preflight answered only for allow-listed origins; `Access-Control-Allow-Origin` set to the exact origin, never `*`; methods `GET, POST, OPTIONS` | `SCS_CORS_ORIGINS` (comma-separated exact origins, off by default) | Threat #6 CORS misconfiguration |
| **Structured access logging** | One JSONL line per request to `logs/api-access.jsonl` (`method`, `path`, `status`, `duration_ms`, hashed `client`, `auth`, `rate_limited`). Never logs Authorization headers, bodies, query strings, or credentials. | `SCS_ACCESS_LOG` | Audit, detection of abuse; Privacy-safe |
| **No shell interpolation** | All subprocess use argv lists with `shell=False` semantics + timeouts | — | Threat #2 command injection |

### How this preserves the existing design

- **Browser never triggers writes.** The static `website/` holds no token, so
  the mutating endpoints are reachable only by an authenticated operator (or
  backend job), never from the public S3 page. The dashboard's read-only
  refresh (status, detections, incidents, AI advisory, AWS observability) is
  fully preserved without authentication.
- **AWS stays server-side.** `POST /api/aws/sync`/`GET /api/aws/logs` run on
  the backend with the local credential chain; the browser never contacts AWS
  and never receives credentials.
- **Modules 1–5 enforcement and Module 6/7 boundaries are untouched** — only
  the API surface in `app/api.py` and its tests were changed.

### Files changed

| File | Change |
|---|---|
| `app/api.py` | Added `before_request`/`after_request` guards: auth, rate limiting, CORS preflight, access logging; advertised these in `/api/config`. |
| `tests/test_api.py` | Updated POST tests to authenticate; added `HardeningTestCase` (auth, 429, CORS, logging). |
| `tests/test_security_gate.py` | Updated `SecurityScanAPITestCase` to send the bearer token. |
| `README.md` | Added a "Dashboard API & Hardening (Phase 7)" section + env-var table. |
| `.gitignore` | Ignore generated `logs/`. |
