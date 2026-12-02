# R2 Evidence Mirror — Security Guide

## Trust boundaries

- **Local evidence is authoritative.** The mirror only reads it. No delete,
  move, or rewrite operation exists in the synchronization path.
- **Credentials live only on the host**, in the process environment or the
  gitignored `monitoring/r2/r2.env` (chmod 600 / user-only ACL). They are
  never written to the ledger, returned by the API, or included in logs.
- **The browser is untrusted.** The dashboard holds no token and calls only
  open read-only status endpoints.
- **The Kubernetes pod is outside the trust path.** It has no R2 route and
  no credentials.

## Credential handling

- The entry scripts use hidden secret input and never echo the values.
- `config.redacted()` exposes only booleans and labels:
  `credentials_configured`, `account_id_configured`, `endpoint_kind`,
  bucket, region, prefix, limits, and warnings.
- Error mapping replaces URLs with `<redacted-url>` and suppresses text that
  looks like a secret, access key, token, or password.
- `tests/test_r2_security.py` scans Git-tracked files for real credential
  assignments and asserts that API/CLI responses do not contain sentinel
  secrets.

## Endpoint and transport validation

- HTTPS is required. `http://` is rejected unless both
  `SCS_R2_ALLOW_CUSTOM_ENDPOINT=1` and `SCS_R2_ALLOW_INSECURE_ENDPOINT=1`
  are set for a local test server.
- The host must match `^[a-f0-9]{32}\.r2\.cloudflarestorage\.com$` unless a
  custom endpoint is explicitly allowed. This blocks SSRF to metadata
  services, localhost, and arbitrary internal hosts.
- A bucket path in the endpoint is rejected; R2 uses an account-level
  endpoint without the bucket suffix.
- If both an account ID and endpoint are supplied, they must match.
- TLS certificate verification is on (`CERT_REQUIRED`, certifi CA bundle).
  Redirects are disabled in the HTTP pool.
- Timeouts are bounded (default 15s) and object downloads are capped by
  `SCS_R2_MAX_FILE_BYTES`.

## Evidence selection and data loss prevention

- Only the fixed category allow-list in `r2_archive/evidence.py` is
  considered. Source code, `.env` files, `monitoring/r2/r2.env`, and
  arbitrary paths are never candidates.
- Git-tracked evidence is excluded by default. Enabling a category requires
  the explicit `SCS_R2_INCLUDE_TRACKED` allow-list.
- Files containing private keys, AWS/GitHub/Slack/Stripe/Google keys, JWTs,
  bearer tokens, or credential assignments are excluded and reported by
  label only (never by content).
- Binary files, symlinks, unreadable files, and oversize files are excluded.
- JSONL snapshots are trimmed to the last complete newline so a partially
  written record cannot be leaked or uploaded.
- There is no automatic remote or local deletion. `SCS_R2_RETENTION_DAYS`
  is informational only.

## API authentication and authorization

- `POST /api/r2/sync` is in `MUTATING_ROUTES` and requires a constant-time
  bearer-token check against `SCS_ADMIN_TOKEN`. If no token is configured,
  the request fails closed with `503`.
- `GET /api/r2/objects`, `/api/r2/download`, and `/api/r2/pending` are
  protected reads (they expose evidence inventory or bytes) and require the
  same token.
- `GET /api/r2/status`, `/api/r2/health`, and `/api/r2/stats` are open
  read-only status endpoints; they contain no credentials.
- Rate limiting applies to all API routes. Downloads and synchronization
  consume the smaller write budget. `429` responses include `Retry-After`.
- CORS stays exact-origin; there is no wildcard.

## Download safety

- Object keys must match `^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$` and must not
  contain `..` or start with `/`. Traversal is rejected before any network
  call.
- By default only keys recorded in the local ledger can be downloaded.
  `SCS_R2_DOWNLOAD_REMOTE=1` is an explicit opt-in; the key is still
  validated and the response is size-capped.
- Downloaded bytes are hashed and compared with the ledger (or remote
  metadata when allowed) before the file is written. A mismatch returns
  `integrity_mismatch` and no partial file is kept.

## Safe failure

- Unavailable cloud services produce `offline`/`unconfigured`/`disabled`
  states, never a fake success.
- Exceptions are mapped to stable codes; tracebacks and signed URLs are not
  returned by the API or CLI.
- Local evidence remains readable and authoritative while R2 is unreachable.
- A second worker is refused rather than allowed to race.

## Verification evidence

Automated checks cover configuration validation, SSRF/endpoint rejection,
path traversal, token enforcement, rate limiting, secret redaction, sensitive
content exclusion, tracked-file exclusion, integrity, retry, offline recovery,
concurrency, scheduler lifecycle, and frontend credential hygiene. See
`docs/R2_TESTING.md` for the exact test modules and the live-validation
sequence.

**Live verification evidence:** real Cloudflare authentication; real synthetic
upload; remote listing/pagination; real download; SHA-256 equality; duplicate
prevention; host-side API; and dashboard `/dashboard` serving were verified.
Only synthetic content was used. No real project evidence was uploaded.
Scheduler lifecycle is tested; scheduler is left stopped.
