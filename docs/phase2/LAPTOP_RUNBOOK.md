# Laptop Runbook - Final Acceptance (Kind cluster)

Commands only. Run them in order, one at a time. Everything in Step 1 is
read-only. Steps 2-5 change the cluster; a short warning marks each one.
Windows: use Git Bash or WSL for the bash pipelines.

## Step 1 - Isolated clone + read-only preflight

WARNING: do NOT run this phase inside `C:/Final Year Project`. That tree
holds your uncommitted work and `C:/secure-container-phase2-archive`;
checking out over it risks both. Clone into a NEW directory instead -
`git clone` fails safely if the target already exists and is non-empty,
so the existing tree cannot be overwritten by this step.

```bash
git clone https://github.com/mk473-code/secure-container-sandbox.git "C:/Final Year Project - Phase2"
cd "C:/Final Year Project - Phase2"
git checkout phase2/stage-30-final-docs
git log --oneline -3
python --version
kubectl config current-context
kubectl get pods -n secure-container-sandbox
kubectl get pods -n monitoring
python -m pytest tests/ -v --deselect tests/test_security_gate.py::SecurityGateIntegrationTestCase
```

The clone may ask for your GitHub credentials once (the repo is private).

Expected: context is `kind-scs`; sandbox + falco pods Running; the suite
passes (416 tests with that one deselection - the deselected class of 6
needs local Docker/Trivy images; run it too if those images exist locally).
If `kubectl config current-context` prints something else (e.g.
`docker-desktop`): run `kubectl config get-contexts`; if a `kind-scs`
entry exists, point kubectl at it with `kubectl config use-context
kind-scs` (only changes which cluster kubectl talks to - nothing on any
cluster is modified). If there is no `kind-scs` entry, STOP and recreate
the Kind cluster before continuing.

```bash
python monitoring/attack_lab.py --report monitoring/reports/attack-lab-report.json
type monitoring\reports\attack-lab-report.json
```

Expected: "6/6 scenarios passed; chain intact". This is the offline
integration rehearsal: real detector + real response engine, dry-run.
Its alert/incident logs go to `monitoring/lab/`, isolated from the live
store; it refuses to overwrite existing logs unless you pass `--force`.
This step is OPTIONAL: the same chain is covered by the test suite
(tests/test_attack_lab.py).

```bash
bash scripts/backup-state.sh
```

Expected: `backups/sandbox-state-<timestamp>.tar.gz` plus a verified
sha256 manifest. Keep this archive - it is your pre-acceptance backup.

## Step 2 - Start the continuous collector (dry-run first)

WARNING: starts a long-running process writing alert/incident logs. It
plans responses but does NOT touch the cluster while --dry-run is set.

```bash
python -m monitoring.collector --dry-run --follow --source-cmd "kubectl --context kind-scs logs -n monitoring -l app.kubernetes.io/name=falco -f --since=1s"
```

If the Kubernetes API stream keeps failing (for example `http2: client
connection lost` or `TLS handshake timeout` through Docker Desktop's
port-forward), bypass the API transport and read the Falco container
logs straight off the node through Docker instead (replace the node name
with the one running the sandbox workload):

```bash
python -m monitoring.collector --dry-run --follow --source-cmd "python -m monitoring.falco_docker_source --node scs-worker"
```

The Docker source selects exactly one running `falco` container in the
requested namespace using node-local CRI metadata, derives the current
pod UID/attempt log path and checks readability. It rechecks every thirty
seconds asynchronously and switches when the running container changes.
A failed recheck keeps the existing tail and reports DEGRADED with the
current attempt unverified. Retries back off to at most five minutes;
event reading continues during checks. This source-specific degraded
state is reported on stderr, not in the collector heartbeat. It replays the
current file on startup/switch; collector watermark and duplicate gates
handle replays. Files deleted or rotated away while offline can still be
lost. It requires node-local `crictl`, `stdbuf`, and `tail`.

Startup preflight failure exits 78, so the collector stops once instead
of retrying forever. The sensor may still be starting; check its state
before rerunning. Runtime interruptions reconnect with backoff. The
Docker route changes nothing on the cluster and is not a synthetic
substitute, but it does not repair an unhealthy node/container runtime.

A selected-path message, silence, or a startup heartbeat is NOT evidence
that events are flowing. Only the fresh real event and persisted incident
in Step 3 verify that path. Check for independent responders before the
event: this collector's `--dry-run` does not disable other processes.

Use `--follow`, not a plain pipe: only an explicitly configured source
counts as a configured Falco collection path, so the dashboard's live
feed reports `live`. A one-shot `kubectl logs ... | collector` pipe is
treated as unconfigured by design. Leave this terminal open. Open a
second terminal for Step 3.

Optional multi-workload policy: copy
`monitoring/workload-config.sample.json` to
`monitoring/workload-config.json`, edit namespaces/policies, and add
`--workload-config monitoring/workload-config.json` to the collector
command. Without it, the strict single-namespace allowlist is unchanged.

## Step 3 - Generate a real event

WARNING: executes a shell inside the sandbox pod (the actual attack
simulation; it is the safe, intended test).

```bash
kubectl exec -n secure-container-sandbox deploy/secure-container-sandbox -- sh -c "id"
```

Expected in the collector terminal within seconds:
`[collector] Sandbox Shell Spawned -> dry_run_planned`

```bash
python monitoring/investigation.py --help
type monitoring\incidents\incident-log.jsonl
```

Expected: one new chained incident with result `dry_run_planned` and a
MITRE technique. Wait 1 minute, run the exec again:

```bash
kubectl exec -n secure-container-sandbox deploy/secure-container-sandbox -- sh -c "id"
```

Expected: second event recorded, response shows `skipped_duplicate`
(dedupe window is 10 minutes).

## Step 4 - Live authorized response (no dry-run)

WARNING: REAL response. On a genuine CRITICAL alert the collector will
scale the sandbox deployment to 0 and back to 1. The app restarts. Stop
the dry-run collector (Ctrl+C) first.

```bash
SCS_KUBECTL_CONTEXT=kind-scs python -m monitoring.collector --follow --source-cmd "kubectl --context kind-scs logs -n monitoring -l app.kubernetes.io/name=falco -f --since=1s"
```

`SCS_KUBECTL_CONTEXT` pins every responder kubectl call (scale,
rollout, verify) to the Kind cluster even if your default context
changes later; the `--context` in the source command pins the Falco
stream the same way.

```bash
kubectl exec -n secure-container-sandbox deploy/secure-container-sandbox -- sh -c "id"
kubectl get pods -n secure-container-sandbox -w
```

Expected: collector prints `response_complete`; the old pod terminates
and a replacement becomes Ready; incident log gains a chained record with
`verification: all Module 3 security controls intact`. This is the live
acceptance: real Falco event -> detection -> authorized response ->
verified recovery -> tamper-evident record.

## Step 5 - Dashboard check

```bash
python app/app.py
```

Open http://localhost:5000/dashboard (or the URL the app prints) and
press Refresh. Expected in the Runtime Security section: Live feed =
live (only while the collector is consuming the Falco stream), incident
count >= 3, audit chain intact, investigation cases list the exec events
with MITRE techniques and a Lifecycle column, the case filter narrows by
text and severity, the Recent risk events panel shows the top composite
scores with provenance badges (falco = real, attack-lab = synthetic and
down-scaled), analytics card shows counts by severity/rule, and the
threat-intel card shows "not run" until you supply indicators. AI
analysis card shows records after running:

```bash
python -m ai.analysis
```

## Optional features (all OFF until you configure them)

- Central policy: `config/policy.json` ships with defaults that match
  current behavior. Edit it (e.g. gate severities), validate with
  `python -m config.policy --check`, and the gate picks it up on the next
  run. `$SCS_POLICY_FILE` points at an alternate file.
- Provenance attestation: after building an image/artifact,
  `python -m supply_chain.attestation generate <artifact> --ref <commit>`,
  then verify with
  `SCS_ATTESTATION_KEY=<your key> python -m supply_chain.attestation verify security/reports/attestation.json --artifact <artifact>`.
  Without your key the attestation is "unsigned" - that is honest, not an
  error. The key is yours; never commit it.

- Notifications: copy `monitoring/notify-config.sample.json` to
  `monitoring/notify-config.json`, set `enabled: true` and your
  `webhook_url`. Until then zero notifications are sent.
- RBAC: stage 14 implements roles/tokens but it is DISABLED BY DEFAULT.
  The dashboard API must stay loopback-only until you enable RBAC and
  test it. Do not expose port 5000 before that.
- AWS sync: copy `monitoring/aws/.env.example` to `monitoring/aws/.env`,
  fill AWS_BUCKET/AWS_REGION, test with
  `bash scripts/sync-schedule.sh --once`, then schedule `--once` via
  cron/Task Scheduler. Without the .env the wrapper refuses with zero
  AWS calls.
- Image signing: Actions -> "Sign image" workflow is manual-only; it
  needs a pushed image reference.

## If something fails

- Collector prints nothing: Falco rule set may not be loaded;
  `kubectl get cm -n monitoring` and re-apply monitoring/falco-rules/.
- Response fails mid-way: incident shows `response_failed` plus a
  rollback step; the pod is restored automatically. Paste the incident
  JSON to me.
- Stale-timestamp errors: the Falco clock vs laptop clock differ;
  detection still records the event observationally.
- Restore state: `bash scripts/restore-state.sh backups/<archive>.tar.gz --dry-run`
  to preview, then with `--force` if you accept overwriting live state.


