# Website ↔ Backend Integration Plan (Secure Container Sandbox)

> Status: **Implemented and hardened.**
> Scope: expose the existing, working Modules 1–7 through a secure API layer so
> the static `website/` frontend can drive a real dashboard. This plan modifies
> no security module and preserves the existing enforcement and AI boundaries.
>
> **AWS removal / optional R2 mirror:** the former AWS S3/CloudWatch archival
> layer has been removed. Module 6 is a **Local Evidence Archive** whose local
> files remain authoritative. An optional, host-side, local-first mirror can
> copy the strict evidence allow-list to a private Cloudflare R2 bucket using
> the MinIO S3-compatible SDK. It is inert until credentials are configured,
> never deletes local evidence, and the restricted Kubernetes pod cannot reach
> R2. Live cloud validation is pending. See `docs/R2_ARCHIVE.md`.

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
  audit/             #   tamper-evident audit chain (Phase 2)
ai/                  # Module 7 — advisory-only analysis
  analysis.py        #   orchestration (run_analysis, providers, fallback)
  provider.py        #   Provider interface
  prompts.py         #   prompt assembly
  schemas.py         #   incident loading/filtering, record validation
  providers/         #   local_ollama.py, local_rulebased.py
scripts/             # scan-image.sh/.ps1, verify-sandbox.sh, demo-runtime-detection.sh,
                     #   demo-automated-response.sh, analyze.sh/.ps1
website/             # Static dashboard (index.html, style.css, script.js)
tests/               # unittest tests (test_app, test_security_gate, test_detector,
                     #   test_response, test_ai_analysis, test_api)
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
| 6 | Local Evidence Archive | Local, generated artifacts retained on the host: `monitoring/alerts/`, `monitoring/incidents/`, `monitoring/analysis/`, `monitoring/audit/`, `security/reports/`, and `docs/reports/*.md`. `/api/modules` reports local availability plus optional mirror state. An optional host-side Cloudflare R2 mirror copies the allow-list and records state in SQLite | Local-first, optional mirror |
| 7 | AI Advisory | `ai/analysis.py` (`run_analysis`, `analyze_incidents`, provider fallback), `ai/schemas.py` (loads incidents, `rule_based_analysis`, record validation), providers: `local_rulebased.py` (deterministic fallback), `local_ollama.py`. Read-only: imports no kubectl, writes only analysis logs/reports | **Advisory-only — never enforces** |

### Data artifacts (source of truth for a dashboard)

| Artifact | Producer | Notes |
|---|---|---|
| `security/reports/vulnerability-report.json` | Module 2 gate | Trivy JSON + gate evaluation |
| `monitoring/alerts/alert-log.jsonl` | Module 4 detector | JSON-lines alerts |
| `monitoring/incidents/incident-log.jsonl` | Module 5 response | Full incident audit (steps, verification) |
| `monitoring/analysis/analysis-log.jsonl` | Module 7 AI | Advisory records (validated by schema) |
| `monitoring/audit/` | Phase 2 audit module | Tamper-evident hash chain |
| `docs/reports/*.md` | Module 7 AI | Human-readable Markdown reports |
| Live cluster state | Module 3 deployment | `kubectl`-reachable only from the machine holding kubeconfig |

### Architectural invariants that must survive integration

1. Modules 1–5 are the **authoritative enforcement path**. Module 5's
   deterministic policy is the only thing that isolates/replaces workloads.
2. Module 7 AI is **read-only advisory**. It must never call kubectl, never
   gate/ungate an image, and never trigger or suppress a response.
3. Module 6 is **local-first**. Local files are authoritative and are never
   deleted by the optional R2 mirror. The mirror never becomes part of the
   enforcement decision path.
4. Secrets never live in code; `ai/.secrets/`, `monitoring/r2/r2.env`, and
   generated local logs are gitignored. R2 credentials are optional and are
   required only for the mirror.
5. Dry-run support exists throughout and must remain available.

---

## 2. Existing Functions/Scripts That Can Be Exposed Through an API

The Flask app (`app/app.py`) already has an application factory (`create_app()`).
The API blueprint is registered there without touching existing logic.
Each existing function/script maps to a thin wrapper that invokes it as-is:

| Existing capability | Function / script | API exposure |
|---|---|---|
| Service identity | `app/index()` | `GET /api/status` (already-safe metadata) |
| Health probe | `app/health()` | `GET /api/health` (wraps existing endpoint) |
| Trivy scan + gate | `security.gate.run_trivy_scan()`, `security.gate.evaluate_report()` | `GET /api/security/scan` (read latest report) and `POST /api/security/scan` (trigger a real scan; long-running) |
| Sandbox verification | read-only kubectl checks in `app/api.py` | `GET /api/sandbox` |
| Recent alerts | read `monitoring/alerts/alert-log.jsonl` | `GET /api/detections?limit=&severity=` |
| Incident audit log | read `monitoring/incidents/incident-log.jsonl` | `GET /api/incidents?limit=&severity=` |
| AI advisory analysis | `ai/analysis.run_analysis()` via `scripts/analyze.sh` | `GET /api/ai/analysis` (read log) |
| Latest advisory reports | read `docs/reports/analysis-*.md` / analysis log | `GET /api/ai/reports` |
| Local evidence availability | module registry reads local artifact files | `GET /api/modules` (Module 6 status) |

**Important:** the API layer only *invokes* existing modules (importing
`security.gate`, reading local artifacts, or running a fixed local command).
It does not reimplement, fork, or weaken any policy logic.

---

## 3. Required API Endpoints

Blueprint: `app/api.py`, registered in `create_app()`.

### Read-only (safe by default)

| Method | Endpoint | Backend source | Purpose |
|---|---|---|---|
| GET | `/api/health` | `app/health()` | Liveness for the dashboard |
| GET | `/api/modules` | metadata + module registry | Which modules are present/complete, including local archive availability |
| GET | `/api/security/scan` | `security/reports/vulnerability-report.json` | Latest gate result (pass/fail, severities, CVEs) |
| GET | `/api/sandbox` | `kubectl get` (read-only) | Deployment/pod state + security-context snapshot |
| GET | `/api/detections` | `monitoring/alerts/alert-log.jsonl` | Detection feed (Module 4) |
| GET | `/api/incidents` | `monitoring/incidents/incident-log.jsonl` | Response audit trail (Module 5) |
| GET | `/api/ai/analysis` | `monitoring/analysis/analysis-log.jsonl` | Advisory records (Module 7) |
| GET | `/api/ai/reports` | `docs/reports/*.md` | Latest advisory reports |
| GET | `/api/config` | safe constants | Capability flags + limits (never secrets) |
| GET | `/api/r2/status` | `r2_archive.status.build_status()` | R2 state, metrics, categories, scheduler heartbeat (no credentials) |
| GET | `/api/r2/health` | live R2 probe | Connection health and latency |
| GET | `/api/r2/stats` | ledger + probe cache | Metrics subset for the dashboard |

### Protected reads (evidence inventory or raw evidence)

These are GETs but require the same bearer token as a mutation because they
expose evidence or arbitrary object bytes.

| Method | Endpoint | Backend source | Purpose |
|---|---|---|---|
| GET | `/api/r2/objects` | SQLite ledger / R2 listing | Inventory; `?source=remote` uses paginated R2 listing with ledger fallback |
| GET | `/api/r2/pending` | SQLite ledger | Pending and failed uploads |
| GET | `/api/r2/download` | R2 + ledger SHA-256 | Verified evidence download; key validated and traversal-proof |

### Actions (mutating; authenticated and rate-limited)

| Method | Endpoint | Backend invocation | Safeguards |
|---|---|---|---|
| POST | `/api/security/scan` | `security.gate.run_trivy_scan()` | Restrict `--image` to an allow-list; bearer token; rate-limited; returns `503` in the read-only in-cluster environment instead of failing |
| POST | `/api/r2/sync` | `r2_archive.sync.run_sync()` | Bearer token; write rate budget; `full`/`retry`/`verify` only; `409` when a worker is busy |

---

## 4. How the Static Frontend Communicates with the Backend

The website is plain static files (HTML/CSS/vanilla JS). It is served by any
provider-neutral static host (or the Flask app itself) — the project uses no
cloud provider. To talk to a backend on a different origin:

- Serve the static files from the same origin as the API during local
  development (simplest; no CORS needed).
- For a separate deployment, put the API behind a TLS-terminating reverse
  proxy and allow-list the exact static-site origin with
  `SCS_CORS_ORIGINS`. `Access-Control-Allow-Origin` is always the exact
  origin, never `*`.
- The API base is resolved by `website/script.js`: relative `/api/*` when the
  page is served from the Flask origin, otherwise an explicit local backend
  origin. No credentials or tokens are embedded in the static files.

Authentication for a mutating action is a single shared admin token issued
out-of-band, sent as `Authorization: Bearer ...`. Read-only endpoints stay
open for the public dashboard.

---

## 5. Security Risks of Exposing the Backend

| # | Risk | Why it matters here | Mitigation |
|---|---|---|---|
| 1 | **Arbitrary image scan abuse** | `POST /api/security/scan` pulls and scans an image | Bearer token, rate limiting, image-reference allow-list, timeouts |
| 2 | **Command injection via wrappers** | Endpoints invoke `gate.py` and read-only `kubectl` | Never interpolate user input into shell strings; use argv arrays (`subprocess.run([...])` with `shell=False`); validate/allow-list image names; fixed script paths |
| 3 | **Kubeconfig / Docker socket exposure** | The API host holds cluster credentials | API process runs as a dedicated low-privilege user; bind to localhost or a trusted proxy only |
| 4 | **Log/JSONL information disclosure** | Incident and analysis logs may contain sensitive event details | Rate limiting; the public dashboard only receives the fields it renders |
| 5 | **CORS misconfiguration** | `*` origin + credentials = cross-site abuse | Exact origin allow-list; no wildcard; off by default |
| 6 | **CSRF on state-changing POSTs** | Browser-based victim could be tricked | Require `Authorization` header (not cookies) + `Content-Type: application/json` |
| 7 | **DoS / resource exhaustion** | Scans are expensive | Rate limiting (per-IP and per-token), bounded log reads |
| 8 | **AI output treated as authority** | Someone could treat AI output as an enforcement decision | Every AI response is labeled advisory; no API path turns AI output into an action |
| 9 | **Supply-chain / dependency risk** | Adding Flask extensions increases surface | Keep dependencies minimal (Flask is the only runtime dependency) |

---

## 6. Keeping Credentials Out of the Browser

The former cloud-credential rules are moot: **no cloud credential exists in
this project.** The remaining rules:

1. **No secret in `website/` files.** No admin token, session token, signing
   logic, or credential-shaped value in `index.html`/`script.js`/`style.css`.
2. **The admin token stays server-side.** It is read from
   `SCS_ADMIN_TOKEN` by `app/api.py`; the static site never holds it.
3. **Generated secrets stay local and gitignored.** `ai/.secrets/` and the
   generated `logs/` directory are excluded from version control.
4. **CORS does not protect secrets.** CORS is browser-enforced only; it is not
   an authentication mechanism — server-side enforcement is the actual
   control.

---

## 7. How the Website Dashboard Interacts with the Real Modules

Dashboard sections and their real data sources (no mocks):

| Dashboard view | Live data source | Module |
|---|---|---|
| **Overview / status tiles** | `GET /api/modules`, `GET /api/health` | 1 |
| **Image security panel** — gate pass/fail, CVE counts by severity, CVE table | `GET /api/security/scan`; "Run scan" → `POST /api/security/scan` | 2 |
| **Sandbox panel** — pod status, security-context checklist | `GET /api/sandbox` | 3 |
| **Detection feed** — live/tail of alerts with severity badges | `GET /api/detections` | 4 |
| **Response panel** — incident timeline with per-step results | `GET /api/incidents` | 5 |
| **Local evidence panel** - artifact availability and honest local-first boundary | `GET /api/modules` (Module 6 `artifacts`) | 6 |
| **Cloudflare R2 mirror panel** - cloud/local/scheduler state, last/next sync, uploaded/pending/failed/verified counts, bytes, categories, offline fallback | `GET /api/r2/status` (read-only; no token in the browser) | 6 |
| **AI advisory panel** — analysis records rendered with a persistent "ADVISORY ONLY — no enforcement" label | `GET /api/ai/analysis`, `GET /api/ai/reports` | 7 |

### Contract-level guarantees the dashboard must reflect

1. **Module 5 remains authoritative.** The dashboard displays incidents only;
   the API exposes no response-trigger endpoint, so Module 5's deterministic
   policy, hard workload scoping, known-rule requirement, and dry-run mode are
   untouched.
2. **Module 7 stays advisory.** Every AI record is rendered as advisory; no
   API path turns AI output into an enforcement action.
3. **Real data only.** Alerts, incidents, analyses, scan results, local
   artifact availability, and R2 mirror metrics come from the actual files,
   SQLite ledger, and live status API. When R2 is unconfigured, offline, or
   disabled, the panel says so instead of fabricating success.
4. **No cloud credential in the browser.** Inventory, raw downloads, and
   manual synchronization require a bearer token and are used only through the
   authenticated API/CLI. The dashboard holds no token and never talks to
   Cloudflare directly.
   The dashboard renders unavailable states honestly rather than fabricating
   data.
4. **Local evidence is not cloud archival.** The archive panel states that
   artifacts are local and that no off-host backup is configured.

---

## 8. Recommended Implementation Order

1. **Phase 0 — Preconditions (no code)**
   Confirm runtime host: a machine with Docker, kubectl + kubeconfig, Falco
   deployed. Decide TLS/reverse-proxy setup and the public origin. Decide the
   auth mechanism (shared admin token vs JWT).

2. **Phase 1 — Read-only API surface (safe first)**
   Create `app/api.py` with the read-only GET endpoints. Register it in
   `create_app()`. No mutation, no subprocess beyond existing read-only
   commands. Add unit tests.

3. **Phase 2 — Sandbox status (Module 3 visibility)**
   `GET /api/sandbox` wrapping read-only `kubectl get` with argv-array
   subprocess and timeouts.

4. **Phase 3 — Frontend wiring (read-only dashboard)**
   Render alerts, incidents, scans, sandbox state, local archive status, and
   AI advisory records with the "advisory only" label.

5. **Phase 4 — Scan trigger**
   `POST /api/security/scan` (allow-listed image, bearer token, rate-limited).

6. **Phase 5 — Hardening & deployment**
   Auth on the mutating endpoint, rate limiting, CORS exact-origin, structured
   access logging, full test suite, and updated README/docs.

---

## 9. Phase 1 Implementation Status (Read-Only Dashboard API)

> **Implemented and tested.** The read-only API surface is built. No
> response-trigger endpoint and no remote-service endpoint exist.

### Endpoints implemented

| Method | Endpoint | Read-only source | Notes |
|---|---|---|---|
| GET | `/api/health` | self | service/health/version |
| GET | `/api/modules` | project files + local artifact checks | presence-based; never claims "running" without proof |
| GET | `/api/sandbox` | read-only `kubectl get` + local `/health` probe | returns **503** when the cluster is unreachable; never exposes kubeconfig |
| GET | `/api/detections` | `monitoring/alerts/alert-log.jsonl` | supports `?limit=` (≤200) and `?severity=` |
| GET | `/api/incidents` | `monitoring/incidents/incident-log.jsonl` | **read-only**; never triggers Module 5 |
| GET | `/api/security/scan` | `security/reports/vulnerability-report.json` | latest Trivy report |
| GET | `/api/ai/analysis` | `monitoring/analysis/analysis-log.jsonl` | advisory records |
| GET | `/api/ai/reports` | `docs/reports/*.md` | advisory report list |
| GET | `/api/config` | safe constants + capability flags | explicitly excludes all secrets |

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
                    "trigger_scan": false, "trigger_ai": false },
  "boundaries": { "module5": "...not triggerable via this API",
                  "module7": "advisory-only",
                  "secrets": "no credentials, tokens, or kubeconfig are ever returned" } }
```

`GET /api/sandbox` (when the cluster is unreachable)
```json
{ "ok": true, "available": false, "reason": "cluster_unreachable",
  "namespace": "secure-container-sandbox",
  "deployment": "secure-container-sandbox" }
```
HTTP status `503`.

### Security considerations (enforced)

- **One mutating endpoint only.** `POST /api/security/scan` is bearer-token
  authenticated and rate-limited; response, AI, and archive triggers do not
  exist.
- **No secrets returned.** `/api/config` and every response are verified by
  tests to contain no credential-shaped values, tokens, kubeconfig paths, or
  environment dumps.
- **Query validation.** `limit` (1–200) and `severity` (a fixed set) are
  validated; anything else returns `400`.
- **Malformed JSONL handled.** Invalid lines are counted and skipped; a
  missing log returns `available: false` with an empty list.
- **No shell interpolation.** kubectl and subprocess calls use argv lists
  (`shell=False` semantics) with fixed values and timeouts; user input is
  never concatenated into a command string.
- **CORS exact-origin, off by default.** Enabled only via
  `SCS_CORS_ORIGINS`; requests from any other origin receive no CORS headers.
  Never `*`.
- **Path discipline.** Filesystem paths are never returned verbatim; only
  safe namespace/deployment identifiers and artifact labels are surfaced.

---

## 10. Phase 7 — Hardening & Deployment (Implemented)

> Status: **Implemented and tested.** Adds authentication, rate limiting,
> exact-origin CORS, and structured access logging. No Module 1–7
> implementation file (`security/`, `monitoring/`, `ai/`, `k8s/`, `scripts/`)
> was modified.

### Controls added (all in `app/api.py`)

| Control | Behaviour | Env configuration | Prevention |
|---|---|---|---|
| **Authentication** | `POST /api/security/scan`, `POST /api/r2/sync`, and protected R2 reads require `Authorization: Bearer <token>`. Constant-time compare (`hmac.compare_digest`). Fail-closed when unconfigured. | `SCS_ADMIN_TOKEN` (fail-closed → `503`; missing/wrong token → `401`) | Scan abuse, CSRF on POSTs |
| **Rate limiting** | Fixed-window buckets, keyed by a hash of the token when present else by client IP; `429` when exceeded | `SCS_RATE_LIMIT_ENABLED`, `SCS_RATE_LIMIT_READS` (1000), `SCS_RATE_LIMIT_WRITES` (300) | DoS / resource exhaustion |
| **Exact-origin CORS** | `OPTIONS` preflight answered only for allow-listed origins; exact origin echoed, never `*`; methods `GET, POST, OPTIONS` | `SCS_CORS_ORIGINS` (comma-separated exact origins, off by default) | CORS misconfiguration |
| **Structured access logging** | One JSONL line per request to `logs/api-access.jsonl` (`method`, `path`, `status`, `duration_ms`, hashed `client`, `auth`, `rate_limited`). Never logs Authorization headers, bodies, query strings, or credentials. | `SCS_ACCESS_LOG` | Audit and abuse detection; privacy-safe |
| **No shell interpolation** | All subprocess use argv lists with `shell=False` semantics + timeouts | — | Command injection |

### How this preserves the existing design

- **Browser never triggers writes.** The static `website/` holds no token, so
  the mutating endpoint is reachable only by an authenticated operator.
- **No cloud calls from the browser.** The static site calls only the local
  Flask API. The optional host-side R2 mirror contacts Cloudflare R2 from
  the host; Module 6 still reads local artifact files and local evidence
  remains authoritative. No cloud credential reaches the frontend.
- **Modules 1–5 enforcement and Module 6/7 boundaries are untouched** — only
  the API surface in `app/api.py`, the dashboard, and their tests changed.
