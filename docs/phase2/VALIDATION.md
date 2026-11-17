# Measured validation, 2026-11-17

Environment: isolated Linux, Python 3.10, Flask 3.0.3; not the user's Windows laptop.

- Initial full suite: 145 tests, one Docker class setup error (execution denied).
- Applicable suite after Phase 2: **194 tests passed**.
- Six existing Docker integration tests excluded explicitly; no parked failures investigated.
- Existing frontend static checks: passed.
- JavaScript syntax check (`node --check website/phase2.js`): passed.
- Actual Flask + Chromium UI smoke: authenticated empty-state overview, API fetches,
  desktop 1360px and mobile 390px screenshots; no horizontal overflow.
- Four synthetic policy scenarios: expected dry-run/observation/rejection outcomes.
  These are clearly labeled synthetic and are not genuine Falco evidence.
- Local in-process benchmark: 100 sequential empty-state overview requests, median
  0.617 ms, p95 0.714 ms, ~0.066 CPU seconds, 374405 peak Python allocated bytes.
  These values exclude a real network, process RSS, cluster/scan latency and laptop load.
  See benchmark-local.json for exact run output and conditions.

Not run: real Docker build, real Trivy image/source scan, live Kind/Falco, genuine
incident recovery, real NetworkPolicy probes, Windows PowerShell, actual image
signature verification, AWS connectivity/upload, end-to-end detection latency,
false-positive/false-negative rates or 8GB-laptop memory evaluation.

Do not interpret unexecuted tests as passing. No deployment or cloud resource was
created. Remote GitHub branch/commit status is tracked separately from local work.

## Remote milestone handoff

Draft PR: https://github.com/mk473-code/secure-container-sandbox/pull/1

The Phase 2 branch is based on the existing main history; main is untouched.
All 39 changed/new files were read back from GitHub after upload. Four editor-only
trailing-whitespace differences were reconciled locally and the 194-test suite
and actual Flask/Chromium smoke were rerun on that content, passing. The recovery
patch was also applied to a clean baseline copy and its 194-test suite passed.
An accidental duplicate nested package initializer was removed on the branch.
The draft remains unmerged, pending review and the genuine local-environment
acceptance work listed above and in LIVE_VALIDATION.md.

## Follow-up safety review

204 applicable tests now pass after actual-pod checks, root-override/ephemeral
container checks, namespace writer serialization and optimistic scale preconditions.
Ten new tests cover these boundaries with fake clusters/mocked kubectl only.
The explicit-context preflight remains unexecuted on Windows. See
SPEC_RECONCILIATION.md for non-environment engineering still outstanding.

## Storage and reconciliation follow-up

225 applicable tests pass. Added 21 tests for bounded read/write allocation,
corrupt/oversized evidence, audit rejection, read-only claim inspection and explicit
claim windows, oversized input, result disagreement, API authorization/503/window
labels and injected incident/final-audit persistence failures. Existing legacy live
response tests now assert retirement, not the removed unsafe live behavior.

## Scanner contract and multi-source intelligence follow-up

240 applicable tests pass. Fifteen new tests exercise supported Trivy report
validation, malformed/empty/unknown-schema rejection, explicit unassessed targets,
source identity on failures, repeated-scan deduplication, failed/unavailable latest
scan handling and retained scan/posture integration through the authenticated API.
These use scanner-output fixtures, not actual Trivy/SBOM execution. Actual browser
smoke still passes on empty evidence and the read-only consistency path.

## Backup boundary follow-up

253 applicable tests pass. Thirteen new tests verify exact configuration paths,
exclusive archive creation, symlink rejection, Secret-manifest refusal, POSIX and
Windows traversal/alternate-stream names, duplicate entries, malformed/bounded
archives, independent checksum requirement and verified-byte staged restore.
No real laptop backup, cluster rollback or cloud recovery is claimed. The symlink
and historical-shell checks explicitly skip if the host cannot support them.

## Read-only identity correlation follow-up

269 applicable tests pass. Fourteen mock-cluster collector tests cover full immutable
ID matching, read-only call scope, short/missing/conflicting IDs, context/namespace,
stale events, UID/name conflicts, container start time, termination, ambiguity and
worker-retained correlation evidence. Two enforcement regressions require a full
current container ID and reject a restarted-container mismatch. All cluster data
is fixture evidence. Actual Falco field availability and Windows/Kind compatibility
remain unverified; no new setup or live read was performed here.

## Disabled local notification outbox follow-up

282 applicable tests pass. Thirteen new tests cover disabled/no-write defaults,
pending-not-delivered states, safe summaries, dry-run labels, rule/policy bounds,
durable dedup/concurrency, interrupted writes, read-only inspection and worker
failure separation; authenticated API inspection is included. Actual browser smoke
clicks both read-only consistency and local-plan controls. No email/webhook or
external transport exists or ran. Queue tests are not delivery evidence.

## Retained investigation/metrics follow-up

295 applicable tests pass. Thirteen new tests cover UTC trends, empty unknown
metrics, exclusion of dry-runs, duration/clock validity, UID-only groups, exact-ID
timelines and lifecycle ordering, with authenticated API checks. Browser smoke
clicks retained metrics and verifies null empty success fraction. No new live
latency, accuracy, collector or cluster measurement is claimed.

## Retained report drill-down follow-up

296 applicable tests pass. Added an authenticated read regression proving scan
and cluster operations are not called and source/window/fetch metadata is exposed.
Actual browser smoke exercises an explicitly synthetic browser-only report fixture,
including plain-text script-shaped content, without writing fixture scan evidence.
Normal screenshots still use genuine empty local state, not those fixtures.

## Windows laptop regression follow-up

The first actual Windows 11 / Python 3.10.11 run at PR head c82af1e ran 296 tests with one failure: the retired shell-demo guard returned 1 instead of 4. That is not counted as a passing laptop suite. Shell discovery is being checked separately; Windows can resolve bare bash to a WSL launcher. The test now selects Git for Windows bash beside git.exe and includes captured stderr/stdout on mismatch. The retired demo contains only its refusal, with no unreachable cluster/attack body; the guard also handles CRLF. Two additional regressions assert the absent command body and CRLF behavior. The updated 298-test suite passes in the development environment, but the updated Windows run is pending. Six Docker exclusions remain unchanged.

The subsequent laptop version-only diagnostic confirmed native Python launched the WSL relay, returning 1 because /bin/bash was absent. No WSL installation is needed: the test uses an explicit Git for Windows Bash path. The updated laptop suite remains pending. Line endings are tolerated by the three-line refusal itself rather than relying on a repository-wide checkout setting.

### Actual Windows retest, November 17, 2026

The user supplied terminal output from the independent review clone on Windows, Python 3.10.11: fast-forward c82af1e to 27d5799, then `scripts/test-local.py`: **298 tests in 9.381s, OK**. The six explicitly excluded Docker/image integration tests remain NOT RUN. This verifies the corrected Git Bash guard and applicable suite on that laptop. It does not prove genuine Falco intake, live response/replacement, network policy enforcement, scanner/signature results or 8GB performance. Original dirty project folder was not updated by these steps; main remains unmerged.
