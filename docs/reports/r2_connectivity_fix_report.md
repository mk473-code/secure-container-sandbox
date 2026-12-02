# Cloudflare R2 Connectivity Fix Report

## 1. Result

**Root cause diagnosed and live connectivity verified.** Real Cloudflare R2
authentication succeeds against `secure-container-evidence` with region
`auto`. Real synthetic upload, remote listing/pagination, real download,
SHA-256 equality, and content-addressed duplicate prevention succeed. Only
synthetic `_smoke` content was used; no real project evidence was uploaded.
Scheduler is stopped. No credential value is printed or committed.

No commit or push. No AWS. No Kubernetes change. No cluster/container restart.
No Docker image/container deletion. No local evidence deletion. No scheduler
start; `scheduler` status `running=false`, `state=stopped`.

## 2. Exact root cause

### Immediate Cloudflare rejection

```json
{
  "exception_type": "S3Error",
  "s3_code": "InvalidArgument",
  "s3_message": "Credential access key has length 91, should be 32",
  "http_status": 400,
  "http_reason": "Bad Request"
}
```

The failing request had a **91-character `R2_ACCESS_KEY_ID`**. Cloudflare R2's
S3-compatible API requires a **32-character R2 S3 Access Key ID**. A
Cloudflare API `Token value`, account ID, endpoint, combined key/secret string,
or other 91-character value is not a valid S3 `R2_ACCESS_KEY_ID`. The R2 S3
**Secret Access Key** is separate. In the failing state, secret length was
182; in current verified state, `R2_ACCESS_KEY_ID` length is 32 and
`R2_SECRET_ACCESS_KEY` length is 64. Values were never printed.

### Project-side sanitization bug

`r2_archive.client._safe_message()` returned `R2 request failed` whenever a
message contained `secret`, `access_key`, `token`, or `password`. Cloudflare's
explanatory `InvalidArgument` message contains `access key`, so the exact
reason was hidden. `R2Client.probe()` returned only `error` code. `status.py`
did not propagate `error_detail`, `http_status`, or `request_id`.

This is why **configuration validation passed** (keys were present, endpoint
was HTTPS account-level, no bucket path, no problems/warnings) while the
server rejected the request.

### Repeated `smoke` duplicate-test bug

`cmd_smoke()` generated a random `nonce` and `created_at`, producing a new
content-addressed key every run. `duplicate_prevented` could not become true.
The synthetic payload is now deterministic; repeated `python -m r2_archive smoke`
uses the same `_smoke/<sha256>.json` key and second run reports
`duplicate_prevented=true`.

## 3. Endpoint, credentials, region, permissions, signing

### Credential loading

- File: `monitoring/r2/r2.env` (gitignored; never printed or committed).
- Canonical names: `R2_ENDPOINT`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`,
  `R2_BUCKET`, `R2_REGION`.
- Aliases: `SCS_R2_ENDPOINT`, `SCS_R2_ACCESS_KEY_ID`,
  `SCS_R2_SECRET_ACCESS_KEY`, `SCS_R2_BUCKET`, `SCS_R2_REGION`;
  `R2_ACCOUNT_ID`/`SCS_R2_ACCOUNT_ID` optional to derive endpoint.
- Precedence: process environment first, then `monitoring/r2/r2.env`.
- Values are stripped; matching outer quotes removed; no shell execution;
  no echo; no logging; no commit.
- `SCS_R2_ENABLED=0` makes it inert. `R2_ACCESS_KEY_ID` must be the R2 S3
  Access Key ID, not a Cloudflare API `Token value`.
- Current sanitized verification: `configured=true`, `problems=[]`,
  `warnings=[]`, `access_key_length=32`, `secret_key_length=64`,
  `credentials_configured=true`, `account_id_configured` separate, bucket
  `secure-container-evidence`.

### Endpoint

- `R2_ENDPOINT=https://<32-hex-account-id>.r2.cloudflarestorage.com`
- HTTPS required; `*.r2.cloudflarestorage.com`; **no bucket suffix/path**;
  no userinfo/query/fragment; optional account match; custom endpoint only
  with explicit `SCS_R2_ALLOW_CUSTOM_ENDPOINT=1`; insecure custom only with
  additional `SCS_R2_ALLOW_INSECURE_ENDPOINT=1`.
- `_endpoint_parts()` extracts host; `_ACCOUNT_HOST_RE` validates 32-hex
  account host; endpoint is not rewritten with bucket.
- Bucket `secure-container-evidence`; region `auto`; `region_auto=true`.

### Bucket permissions

- Requires private bucket + token permission **Object Read & Write**.
- Successful live `list_objects`, `put_object`, `stat_object`, `get_object`
  confirm read/write in this environment. `AccessDenied` is not observed.
- `_TERMINAL_S3_CODES` treats `AccessDenied`, `InvalidAccessKeyId`,
  `SignatureDoesNotMatch`, `NoSuchBucket`, `InvalidArgument`, etc. as
  terminal; transient `SlowDown`, `ServiceUnavailable`, `RequestTimeout`,
  `InternalError`, 5xx as retryable. `NoSuchKey` terminal.
- No token recreation; no bucket recreation; no AWS.

### Request signing / MinIO compatibility

- `minio==7.2.20`, pinned. `Minio(endpoint=host, access_key=..., secret_key=...,
  secure=True, region="auto", http_client=..., cert_check=True)`.
- S3 v4 signing performed by MinIO; no `session_token`; no AWS SDK.
- `urllib3.PoolManager`, `CERT_REQUIRED`, certifi CA bundle, bounded
  connect/read timeouts, no redirects, retry disabled at HTTP layer (sync
  handles retry).
- `R2Error` mapping preserves `code`, sanitized `message`, HTTP `status`,
  `request_id`/`x-amz-request-id`/`CF-RAY`, retryable flag.
- Current `SignatureDoesNotMatch` not observed; `InvalidArgument` was server
  credential validation before permission/signature success, not a TLS error.
- R2-compatible operations used: `list_objects`, `put_object`, `stat_object`,
  `get_object`; optional `remove_object` only explicit `--cleanup` not used.

## 4. Permanent implementation fixes

### `r2_archive/client.py`

- Replaced `_SECRET_LOOKING` blanket suppression with credential-value
  scrubbing while preserving sanitized Cloudflare/S3 details.
- `_safe_message()` now:
  - removes `http(s)` URLs (`<redacted-url>`);
  - redacts `AKIA...`/`ASIA...`;
  - redacts `access_key`, `access_key_id`, `secret_access_key`,
    `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` assignments;
  - redacts `signature`, `X-Amz-Signature`, `X-Amz-Security-Token`;
  - redacts `Bearer`/`AWS4-HMAC-SHA256` auth material;
  - retains explanatory text like `Credential access key has length 91,
    should be 32`;
  - caps message length.
- Added `R2Error.request_id`; extracts `request_id`, `x-amz-request-id`,
  `CF-RAY` safely; `clean_request_id`.
- `probe()` now returns `ok`, `latency_ms`, `error`, **`error_detail`**,
  **`http_status`**, **`request_id`**, `retryable`.
- No traceback, secret, signed URL, credential, or authorization header is
  returned.

### `r2_archive/status.py`

- Added `probe_error_detail`, `probe_http_status`, `probe_request_id` state.
- Connection now exposes `error_detail`, `http_status`, `request_id` for live
  and cached checks. No credential fields.
- `scheduler` remains stopped unless operator starts it.

### `r2_archive/cli.py`

- `smoke` synthetic payload is deterministic; removed random `nonce`,
  `created_at`, unused `uuid`/datetime imports.
- `smoke` key is `<prefix>/_smoke/<sha256>.json`; real synthetic upload,
  listing, download, SHA-256, duplicate prevention; `--cleanup` optional
  not used.
- `smoke` uses no real project evidence.

### Operational/project fixes retained

- no AWS; MinIO only;
- no Kubernetes change; host-only;
- no fake success; no scheduler inside Flask;
- no local evidence deletion;
- scheduler graceful stop-file;
- existing sanitized config, strict evidence allow-list, SQLite ledger,
  stable snapshots, retry, offline recovery, concurrency locks.

## 5. Live connectivity results (real bucket, synthetic only)

`python -m r2_archive status --probe`:

```json
{ "state": "healthy", "connection": { "ok": true, "state": "online", "error": "", "error_detail": "" } }
```

`python -m r2_archive smoke`, run twice:

First:

```json
{
  "ok": true,
  "state": "healthy",
  "connection": { "ok": true },
  "listed": true,
  "downloaded": true,
  "downloaded_bytes": 108,
  "sha256_match": true,
  "duplicate_prevented": false
}
```

Second:

```json
{
  "ok": true,
  "state": "healthy",
  "connection": { "ok": true },
  "listed": true,
  "downloaded": true,
  "downloaded_bytes": 108,
  "sha256_match": true,
  "duplicate_prevented": true
}
```

Key: `secure-container-sandbox/evidence/_smoke/<sha256>.json`.
`sha256` equals content SHA-256. Synthetic payload only. Not real evidence.

Remote listing `python -m r2_archive list --remote --limit ...` succeeds;
`available=true`, `source=remote`, `next_cursor` for pagination. No real
project evidence was uploaded by this verification.

## 6. Host-side API and dashboard connectivity

Using Flask `create_app()` test client on host (not Kubernetes), with a
synthetic admin token in-process (not printed), real configured R2, and no
`POST /api/r2/sync`:

- `GET /api/r2/status` → 200, `ok=true`, `connection.ok=true`, `state=healthy`
- `GET /api/r2/health` → 200, `connection.ok=true`
- `GET /api/r2/stats` → 200, `connection.ok=true`
- `GET /api/r2/objects?source=remote&limit=2` → 200 + bearer, `source=remote`, `count=2`, `next_cursor`
- `GET /api/r2/pending` → 200 + bearer, `pending_count=0`, `failed_count=0`
- `GET /api/r2/download?key=<synthetic-_smoke-key>` → 200 + bearer, attachment, `sha256_match=true`, bytes=108
- `GET /dashboard` → 200 HTML, `r2-panel-state` present
- scheduler `running=false`, `state=stopped`

Protected reads require `SCS_ADMIN_TOKEN` bearer. No token in frontend.
No claim Kubernetes can reach R2.

`node tests/frontend_check.js` → all passed.
`node tests/frontend_offline_check.js` → all passed.

## 7. Regression test results

Compilation `python -m compileall -q app security supply_chain monitoring ai
audit tests r2_archive` → exit 0.

R2 regression:

```
PYTHONPATH=. python -m unittest \
  tests.test_r2_config tests.test_r2_integrity tests.test_r2_evidence \
  tests.test_r2_ledger tests.test_r2_sync tests.test_r2_security \
  tests.test_r2_api tests.test_r2_scheduler
```

- Ran **83**
- Passed **83**
- Failed **0**
- Skipped **0**

Full project regression `PYTHONPATH=. python -m unittest discover -s tests`:

- Ran **252** (169 pre-existing + 83 R2)
- Passed **248**
- Failed **2** — `test_project_image_available`, `test_trivy_image_available`
  because Docker daemon is not running and `secure-container-sandbox:v5` /
  `aquasec/trivy:0.76.2` unavailable. Not R2 regressions.
- Skipped **2** — real Trivy scan tests requiring same image.

One R2 scheduler test previously flaked once under PowerShell output/stderr;
standalone rerun passed; subsequent full R2 run passed 83/83. Honest note.

## 8. Modified files (this connectivity fix)

- `r2_archive/client.py`
- `r2_archive/status.py`
- `r2_archive/cli.py`
- `docs/R2_ARCHIVE.md`
- `docs/R2_SECURITY.md`
- `docs/R2_TESTING.md`
- `README.md`
- `PROJECT_PLAN.md`
- `docs/reports/r2_connectivity_fix_report.md` (this report)

`monitoring/r2/r2.env` is gitignored and was not printed or committed by this
work. No `k8s/*`, NetworkPolicy, Docker image, local evidence, or pre-existing
uncommitted change was modified by this fix. No scheduler was left running.
No commit/push.

## 9. Remaining blockers

1. **Docker daemon unavailable**; image build + image-dependent tests cannot
   run; no image deleted/restarted. R2 itself does not require Docker.
2. **Scheduler intentionally stopped** per restriction; start only after
   `python -m r2_archive smoke` + `python -m r2_archive status --probe`.
3. **Real project evidence sync not run** per "do not upload real project
   evidence yet"; run later `python -m r2_archive sync --mode full`.
4. No AWS; no cluster change; no live pod validation.
5. `docs/reports/final_phase2_r2_report.md` remains historical prior report;
   this report records current fix.
