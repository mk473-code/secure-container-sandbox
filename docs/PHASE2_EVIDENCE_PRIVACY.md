# Phase 2 Evidence Privacy and Reconciliation Review

## Scope

Review of generated evidence, R2 mirror contents, SQLite ledger, local files,
Windows ACLs and POSIX permission templates before enabling unattended
real-data synchronization. No evidence was deleted, overwritten or fabricated.

## Local evidence and allow-list

R2 discovery uses a strict allow-list in `r2_archive/evidence.py`. Only these
relevant patterns can become mirror candidates:

- `monitoring/alerts/alert-log.jsonl`
- `monitoring/incidents/incident-log.jsonl`
- `monitoring/analysis/analysis-log.jsonl`, `monitoring/analysis/*.json`
- `security/reports/*.json` (allow-listed named reports)
- `monitoring/audit/audit-log.jsonl` (Git-tracked, excluded by default)
- `docs/reports/*.md` (Git-tracked, excluded by default)
- `monitoring/cases/*.json` (new Phase 2 investigation cases)
- `monitoring/threatintel/matches.jsonl` (new Phase 2 threat matches)

Source code, `.env` files, `monitoring/r2/r2.env`, credentials, arbitrary
project files, symlinks, binary files, oversize files and credential-shaped
content are rejected. Git-tracked evidence is excluded unless an operator
explicitly opts a category in.

## Investigation evidence

`monitoring.investigation.persist_investigation_evidence()` reads the real
incident log, classifies each incident and writes:

- `monitoring/cases/incident-cases.json` — primary JSON array for R2.
- `monitoring/cases/incident-cases.jsonl` — detailed local JSONL record.

Both use `monitoring.evidence_store`: advisory lock, content deduplication,
SHA-256 evidence hash, sensitive-content scan, atomic `os.replace`, bounded
500-record growth. The source incident log is never modified. Seven real
incidents were persisted; no synthetic cases were created.

## Threat-intelligence evidence

`monitoring.threat_intelligence.persist_threat_intel_evidence()` reads real
alerts and the trusted indicator set at
`monitoring/threatintel/indicators/trusted-indicators.jsonl`, then writes
genuine matches to `monitoring/threatintel/matches.jsonl` with the same
atomic, deduplicated, bounded and sensitive-screened mechanics.

Current state: **indicators unavailable**, so no match file was created and
no matches were fabricated. This is accurately reported by
`missing_paths=['threat_intel']`. To enable this category, an operator must
supply real trusted indicators in that path. `create_sample_indicators()` is
not invoked automatically.

## Evidence count reconciliation

Observed values during review:

| Source | Count | Explanation |
|---|---:|---|
| Previously verified evidence objects | 9 | Earlier verification state |
| Current SQLite ledger | 10 uploaded, 0 pending, 0 failed | Includes one additional assessment report generated during earlier work |
| Current remote non-`_smoke` objects | 10 | Matches ledger exactly |
| Current remote `_smoke` objects | 3 | Synthetic smoke objects, excluded from evidence accounting |
| Current total remote objects | 13 | 10 evidence + 3 smoke |

The nine-to-eight discrepancy was transient and came from comparing different
sets (evidence-only versus smoke-inclusive, and a newly generated assessment
report). Current ledger and remote evidence inventories agree at 10. No object
or local evidence was deleted to reconcile counts.

## Credential permissions

Windows ACL for `monitoring/r2/r2.env` before correction included:

- `BUILTIN\Users:(I)(RX)`
- `NT AUTHORITY\Authenticated Users:(I)(M)`

It was corrected with inheritance removed and only the current user retained:

- `LAPTOP-OBF25AJS\Neelakanta:(F)`

PowerShell bootstrap (`scripts/r2-configure.ps1`) now creates restrictive
ACLs for future credential files. Git Bash bootstrap uses `umask 077` and
`chmod 600`.

## Sensitive-data checks

`monitoring.evidence_store` calls
`r2_archive.evidence.scan_bytes_for_sensitive()` before every generated
record is persisted. This rejects private keys, cloud keys, JWTs, bearer
tokens, credential assignments and binary content. `tests/test_phase2_evidence.py`
verifies exclusion.

## Decision

Unattended real-data synchronization remains **operator-controlled**. The
scheduler is stopped after persistence verification. Start it with
`scripts/r2-sync.ps1 start` only after confirming the evidence sets and
permissions documented here.
