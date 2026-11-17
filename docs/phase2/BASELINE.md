# Phase 2 preservation baseline

Source was retrieved read-only from the connected private repository on
2026-11-17. This is a source snapshot, not a clone with original Git history.
The local recovery commit preserves the retrieved files. Never force-push this
snapshot history over the remote repository. Apply the changes on a new branch
based on the current remote HEAD, reviewing for concurrent changes first.

Initial full discovery on Linux/Python 3.10: 145 tests ran, one class setup
error because Docker execution was denied. No Docker/Kind/Falco setup was
repeated. The two parked image-availability failures were not investigated.

`scripts/test-local.py` explicitly excludes the six existing Docker integration
tests as a class in this environment. `--full` includes them on an appropriately
configured laptop; exclusions are printed and never counted as passing.

Milestone 2 local run: 165 tests passed, six existing Docker integration tests
excluded. Cluster calls in new response tests are simulated using a test double.
This does not verify genuine Falco events, network enforcement, image scans,
Windows, the user's Kind cluster, or AWS.
