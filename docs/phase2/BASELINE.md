# Phase 2 Baseline and Recovery Point

Recorded: 17 Nov 2026.

## Recovery point

- Base branch: `fix/falco-sensor-health`
- Base commit: `906f423eeca1162be0d1ac540a64eac8df945389`
  ("fix: Falco sensor health - add hostPID/hostNetwork, disable collector and tty")
- Phase 2 stage branches fork from this commit. Returning to it restores the
  last known-good project state, including the Falco sensor fix.
- The earlier Phase 2 attempt is preserved on branch `phase2/security-platform`
  (draft PR #1) and in the local archive copy. It is not part of this baseline.

## Test baseline

User-reported local run on 17 Nov 2026 (executed with an external AI
assistant's environment): **150 of 151 tests passed.**

The one failure was
`tests/test_security_gate.py::SecurityGateIntegrationTestCase::test_real_image_has_high_or_critical_vulns`,
an integration test that needs the locally built image
`secure-container-sandbox:v5` and a working Trivy/Docker setup. It is
environment-dependent, not a code regression, and matches the two
image-availability failures the project spec parks for later.

## Verified baseline

The `tests` workflow (`.github/workflows/tests.yml`) runs the same suite in CI
on every push and pull request, deselecting only the environment-dependent
integration test above. The CI run is the independently verified baseline;
the local figure above is reported context, not verified here.

## Known local-only state

The laptop working copy holds uncommitted changes (`app/api.py`, website
files, untracked audit directories) and the archived previous Phase 2 folder.
Both are intentionally excluded from this baseline and remain untouched.
