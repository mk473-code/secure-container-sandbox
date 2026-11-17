# Phase 2 engineering handoff

## Delivery status

This is an implemented, locally tested **Phase 2 milestone**, not a declaration
that the full capstone acceptance criteria have passed. Phase 1 source is retained.
The original documentation's completion statements are historical claims, not
new validation. No test results below establish Windows/Kind/Falco/AWS behavior.

## Architecture

```text
Existing seven-module dashboard + Flask API (retained)
                        |
              additive /api/v2 routes
                        |
       analyst/admin bearer authorization
                        |
    events / incidents / notes / audit / analytics
                        ^
Trusted local management worker, outside untrusted workload
                        ^
           genuine Falco JSONL via stdin
                        |
 normalize -> freshness -> intake dedup -> allowlisted policy
                        |
       dry-run default OR explicit live enforcement
                        |
 pod UID -> ReplicaSet UID -> Deployment UID -> pinned image
                        |
 scale 0 -> wait old workload gone -> unchanged spec -> scale 1
                        |
 rollout -> fresh Ready pod UID -> direct health -> controls
                        |
        JSONL incident + durable claim + hash-chain audit
```

Trivy is the single optional scanner adapter. Cosign verifies digest-pinned
images with an operator-provided public key. AWS is optional archival, never an
enforcement dependency. AI/deterministic analysis is advisory-only.

## Low-resource local start (PowerShell)

Use the existing repository and environment. Do not recreate Kind, Docker or
Falco. Start with a clean branch and preserve any uncommitted work.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Set distinct strong tokens using your local secret manager or secure prompt.
# Do not put actual tokens in source files, screenshots, reports or shell history.
$env:SCS_ANALYST_TOKEN = Read-Host 'Analyst token'
$env:SCS_ADMIN_TOKEN = Read-Host 'Admin token'
$env:SCS_DATA_DIR = "$PWD\data\phase2"
python app/app.py
```

Open `http://127.0.0.1:5000/dashboard`. The seven Phase 1 cards remain. The Phase 2
console at the bottom accepts a token in memory only. Disconnect discards it.
Use the analyst token for ordinary investigation. Admin can add notes/import
indicators. Do not expose this Flask development server to the internet.

There is no cookie/session login in this milestone. Bearer access supports
admin and analyst roles; it does not implement individual user accounts or SSO.
Legacy Phase 1 reads remain unauthenticated, so the whole application remains
local/trusted-network only. Public deployment needs a reviewed HTTPS proxy,
production WSGI server, authentication for legacy data and retention controls.

For a static preview, explicitly add a meta tag to the page head:
`<meta name="scs-api-origin" content="http://127.0.0.1:5000">`.
Hosted same-origin deployment now defaults to relative API URLs rather than
silently connecting every viewer to their own localhost.

## Evidence and tests

```powershell
python scripts/test-local.py
node tests/frontend_check.js
python scripts/simulate-phase2.py
python scripts/benchmark-phase2.py
```

The default runner prints every excluded Docker integration test. It does not
edit/reinvestigate the two parked image tests. Use `--full` only when deliberately
validating the existing suite on the configured laptop.

`simulate-phase2.py` is a **synthetic, dry-run policy test**, not a real attack or
Falco detection demonstration. Synthetic data stays in a temporary directory.
Tests use fake clusters for enforcement; that is test isolation, not a live claim.

See `SPEC_RECONCILIATION.md` for full-scope unfinished engineering,
`VALIDATION.md` for measured results and `LIVE_VALIDATION.md` for what remains.

## Runtime worker

First inspect `policies/phase2.json` and set `kube_context` to the exact existing
context. The policy defaults to the existing single workload. Multiple workloads
in the same namespace are deliberately rejected as ambiguous in this milestone.

A genuine Falco stream can be piped to the management worker:

```text
kubectl --context YOUR_EXISTING_CONTEXT -n monitoring logs -f YOUR_FALCO_POD -c falco --since=30s | python -m phase2.worker
```

The live response path also serializes per namespace across processes and requires
resource-version/current-replica scale preconditions. Actual target and replacement
pod security contexts/images are checked, not only the Deployment template.

This is dry-run by default and never touches the cluster. It rejects timestamps
older than 120 seconds or more than 10 seconds in the future. Avoid replaying
historical logs. Durable intake claims suppress duplicates across restarts.

The stream must include `k8s.ns.name`, `k8s.pod.name`, `k8s.pod.uid`, container
name and event timestamp, or the equivalent normalized keys. Existing Falco
outputs may not provide these. Missing identity must be enriched by a trusted
collector from the live cluster; do not infer/fabricate pod UIDs. Optional read-only enrichment is now implemented, but genuine collection has
**not** been validated here. `--enrich-from-cluster` requires the policy's exact
context and full 64-hex container ID (`container_id` or `container.full_id`). It
matches live running-container status exactly, checks pod/container lifetime and
rejects all identity conflicts. Short 12-character IDs and pod names alone are
never proof. It stores separate correlation evidence; it does not authenticate
arbitrary JSON as Falco output. Only pipe the genuine collector stream.

Enforcement itself also requires that full immutable container ID to match the
current running container. Events for a restarted container are rejected even
when the pod UID/name is unchanged. Use enrichment first in dry-run mode only:

```text
kubectl --context YOUR_EXISTING_CONTEXT -n monitoring logs -f YOUR_FALCO_POD -c falco --since=30s | python -m phase2.worker --enrich-from-cluster
```

This adds bounded read requests, no cluster mutations. Do not replay alert files.
Missing full IDs remain a collector-output gap to resolve on the existing setup;
no Falco installation or output changes were performed here.

Live enforcement additionally requires `SCS_ENABLE_ENFORCEMENT=1` and `--enforce`.
Do not enable it until the live checklist passes. The response engine needs a
trusted kubeconfig with narrow read, scale and pod-proxy permissions. The dashboard
service account remains read-only and must not receive response privileges.
The deployment must be pinned to a scanned, trusted image digest. The existing
v5 mutable tag is intentionally rejected by Phase 2 enforcement.

A failed response is not automatically retried. Inspect the incident and actual
replica state before recovery. An interrupted SQLite `processing` claim is left
for operator reconciliation because a cluster change may already have happened.

The original detector and responder API/dry-run plan remain for compatibility.
Legacy live response now returns `legacy_enforcement_disabled` (exit 4) without
cluster commands, even when the Phase 2 enable variable is set. The historical
response demo stops before its first command, including with `--dry-run`, because
its old dry-run path still executed attack commands and replayed historical logs.
Use only the explicit Phase 2 workflow for live acceptance.

## Storage and audit integrity

Local default: `data/phase2`. Events, incidents, rejected events, notes and audit
records use JSONL. SQLite (Python standard library) stores unique durable claims.
The pod manifest adds a bounded, writable `/data/phase2` emptyDir while retaining
the read-only root filesystem. This volume is ephemeral: pod replacement destroys
it. Run the collector/store outside that sandbox, or mount a reviewed persistent
volume on a separate trusted management service before durable deployment.

Read/write budgets are 256KiB per JSONL record and 16MiB per log. Oversized
or corrupt evidence is unavailable, never a fabricated empty state. Read-only
`python -m phase2.reconcile` and `/api/v2/reconciliation` expose unresolved claims
and evidence disagreement, never retry or clear claims. See `RECONCILIATION.md`.

No unattended retention deletion is implemented. Monitor disk space, back up
security evidence securely and define retention before long-running collection.
Store files only on a local filesystem with correct access controls. A leftover
`.lock` fails closed; inspect the writer before removing an abandoned lock.

Audit records link SHA256 hashes. Verification detects altered internal records
and broken links. It **cannot** detect a cleanly removed tail without a separately
retained checkpoint/head. It is tamper-evident, not immutable/WORM storage or proof
against an administrator who can rewrite every record and checkpoint.

`phase2.recovery.backup` backs up only six named project configuration files, not
arbitrary YAML/JSON under those directories. It excludes new credential documents,
.env and runtime records, rejects symlinks/obvious Secret manifests and never
overwrites an existing archive. This is not a secret scanner: review inline values.
Archives are bounded to 4MiB with 512KiB per member; unknown/duplicate/Windows-path
members are rejected. Restore uses the exact bytes checked once, not a reopened zip. Keep the returned archive hash separately.
`restore_to_staging` checks the hash and restores only to a new directory. It
never overwrites the repo or applies anything to Kubernetes.

## Supply chain

```powershell
python -m phase2.supply source .
python -m phase2.supply sbom .
python -m phase2.supply image YOUR_IMAGE_REFERENCE
```

Add `--retain` to store sanitized reports for the authenticated dashboard.
The adapters require Trivy on PATH and fail as unavailable otherwise. Scanner
JSON must match the supported version-2 envelope and typed findings; malformed
or unknown formats are errors, never PASS. No assessed targets is unassessed,
not proof of clean source/image. SBOM generation is not a vulnerability pass. Source scan
covers vulnerability, secret and misconfiguration scanners; it is not a substitute
for full semantic SAST. Secret snippets are not returned or persisted. SBOM output
must be CycloneDX. Cosign verification is exposed as a Python function using an
operator public key and digest-pinned image. Signing/provenance generation and
registry publishing are not implemented or claimed verified. No new scanner is
installed on the user's laptop by these scripts.

The original Docker-based scan remains for compatibility; it does not work
inside the hardened app pod without external infrastructure. Never mount the
Docker socket or grant privilege to the sandbox to make scanning convenient.

## Kubernetes policies

`phase2.posture.audit_objects` audits supplied Kubernetes JSON objects without
mutation. `python -m phase2.posture objects.json --retain` stores a report for
the console from an operator-captured Kubernetes JSON List. It flags insecure contexts, missing limits, mutable images, wildcard
RBAC, secret access, namespace listing and exposed services.

`k8s/phase2-networkpolicy.yaml` is opt-in and selects **only dedicated workers**
labeled `scs.security/isolation: enforced`. It does not select the existing
Flask/dashboard pod, avoiding accidental loss of API-server access. Ingress is
limited to labeled authorized clients on TCP 5000; egress denied. This is a
policy configuration, not verified isolation. Plain Kind may lack an enforcing
CNI. No CNI installation/change was performed. Permitted and denied probes remain
required. No admission controller or admission policy is installed.

## Optional AWS

Existing `scripts/sync-to-aws.*` remains. Additive `phase2.cloud` separates
configured, connected and synchronized states. `health()` performs explicit
operator-requested STS and bucket checks. `archive()` is dry-run by default;
real writes additionally require `SCS_ALLOW_AWS_WRITES=1`. It confirms S3 metadata
and content length after upload and retries once on failure. No AWS call was made
for this milestone. No account, bucket, IAM principal or paid resource was created.

Set `SCS_AWS_BUCKET` and `AWS_REGION` locally. Standard AWS providers support IAM
roles and shared profiles. Do not put keys into repository files. Scope permissions
to the chosen bucket/prefix (`s3:PutObject`, `s3:GetObject`/HeadObject and bucket
inspection); use the existing CloudWatch policy only if that feature is enabled.
Confirm final permission scope with your AWS account administrator.

Scheduled sync, external notification delivery and cloud report publishing are not enabled.
A disabled local-only notification outbox is implemented; see `NOTIFICATIONS.md`.
It has no transport or recipient configuration and never claims delivery.
They can disclose security data or incur costs and need deliberate configuration.

## Retained multi-source analysis

Overview/advisory analysis includes the latest retained identified source/image
scan for each mode/target and the latest static posture report. Repeated scans of
the same target do not multiply findings. A later error/unavailable scan supersedes
an older successful scan for prioritization, with unavailable coverage disclosed.
Older reports without target/mode identity stay visible but are not scored.
Sanitized vulnerability severity and policy/secret categories feed explainable
factors. This is historical prioritization, not current image safety or full risk:
workload importance, real network/detection effectiveness and source freshness still
need separate evidence. Empty findings are not a security guarantee. Collector
IP/hash enrichment and richer cross-event root-cause analysis remain open.

## Retained investigation and metrics

Incident detail includes an exact-event-ID timeline of retained event, incident,
note and audit entries, ordered by parsed UTC timestamp with unknown times last.
Latest recorded lifecycle comes only from timestamped operator notes, not inferred
recovery. Matching IDs/order are not proof of causality or current workload health.

`/api/v2/analytics` and the console's retained-metrics button expose UTC daily
counts, workload-UID groups, non-dry-run response outcome fractions/sample sizes
and finite measured response durations. Unresolved identities are labeled, never
correlated by pod name alone. Paired event/receipt timestamps give event-to-intake
delay, NOT kernel detection latency. Negative/missing/invalid pairs are unusable,
not zero. Dry runs/observations do not inflate response success. False-positive
and false-negative rates remain unknown without labeled evaluation populations.
All results cover the retained API record window, not complete lifetime history.

## Retained supply-chain/posture drill-down

The console lists the latest 20 retained scanner/posture reports with recorded
source, target, mode and timestamp when present. Unknown provenance remains
unknown; fetched-at is the API read time, not scan/collection time. Counts cover
sanitized vulnerabilities/secret categories, SBOM components and static violations.
"Inspect report" renders bounded plain text, never executes HTML or runs a scan.
The original local report remains the source when the display is truncated.
An old PASS or static zero findings is not proof of current image/cluster safety.
Reads disclose their retained window and explicitly do not trigger scanner or
Kubernetes commands. No fresh scan, CNI enforcement or signature check is implied.

## API summary

JSON, CSV and bounded text-only PDF evidence exports are implemented. PDF output
is ASCII-safe and explicitly marks truncation; JSON exports the latest 1000 retained records, not an archival backup.

All `/api/v2` endpoints require Bearer authorization and return `Cache-Control: no-store`.
Admin: `SCS_ADMIN_TOKEN`; analyst reads: `SCS_ANALYST_TOKEN`.

| Method | Path | Behavior |
|---|---|---|
| GET | /overview | Explainable local risk factors, evidence counts, unverified capabilities |
| GET | /events?q=&severity= | Retained events with bounded search/filter |
| GET | /incidents | Retained incident records |
| GET | /incidents/{event_id} | Incident, related event evidence and notes |
| POST | /incidents/{event_id}/notes | Admin-only note/lifecycle state, audited |
| GET | /audit?head= | Records and chain/checkpoint verification |
| GET | /analytics | Retained UTC trends, sample sizes and measured intake/response metrics |
| GET | /notifications | Local plans/unresolved claims; no transport or sends |
| GET | /reconciliation | Read-only claim/evidence review; no retries |
| GET | /analysis | Deterministic advisory-only investigation summary |
| GET | /supply-chain | Retained sanitized scanner/SBOM reports, no automatic scan |
| GET | /posture | Retained static Kubernetes audits, no live enforcement claim |
| GET | /coverage | Contextual MITRE technique mappings |
| GET/POST | /threat-intelligence | Read matches / admin import IP or SHA256 indicators |
| GET | /export/{events,incidents,audit}?format=json\|csv\|pdf | Authenticated export; CSV formula escaping |

The API has no manual enforcement endpoint. Live response is a local, explicit,
policy-controlled operator action. This avoids giving the dashboard the power to
scale workloads. New API limits: 300 reads/minute and 30 writes/minute per token,
in-process only; a multi-process deployment needs a shared limiter. Requests are
bounded to 256KiB, notes to 2000 characters, indicator imports to 1000 rows.

Threat intelligence accepts operator-attributed inputs only. A source label is
not independent authentication. Matches use structured fields only; output text
is not interpreted as an instruction or proof of a threat. The current runtime
normalizer does not yet populate IP/image hash evidence, so those matches require
a trusted structured collector and are not claimed live.

## Academic authorship and viva

No college rubric or outside-help policy was present in the reviewed source.
Confirm the permitted assistance and attribution requirements with the supervisor.
Keep the student/team as authors. Understand each policy boundary, demonstrate
what was actually tested, identify generated/assisted code where required, and
never present fake-cluster tests as genuine attack detections.

## Limitations / next milestones

1. Verify and integrate genuine Falco UID metadata on Windows/Kind.
2. Digest-pin the trusted image, validate scoped response RBAC and run recovery tests.
3. Test allowed/denied network probes on the actual CNI.
4. Verify genuine Trivy source/image/SBOM output and optional Cosign registry flow.
5. Add richer supply-chain/posture investigation views and operator notifications.
6. Add collector enrichment, bounded retention and crash-consistent incident transactions.
7. Validate optional AWS access using approved credentials and explicit cost limits.
8. Perform actual detection/false-positive evaluation and laptop resource benchmarks.

These are open acceptance gaps, not completed features. A complete capstone signoff
requires the original user acceptance criteria and genuine environment evidence.
