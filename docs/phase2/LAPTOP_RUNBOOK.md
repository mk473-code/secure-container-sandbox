# Laptop Runbook - Final Acceptance (Kind cluster)

Commands only. Run them in order, one at a time. Everything in Step 1 is
read-only. Steps 2-5 change the cluster; a short warning marks each one.
Windows: use Git Bash or WSL for the bash pipelines.

## Step 1 - Read-only preflight (changes nothing)

```bash
git status
git fetch origin
git checkout phase2/stage-09-attack-lab
git log --oneline -3
python --version
kubectl config current-context
kubectl get pods -n secure-container-sandbox
kubectl get pods -n monitoring
python -m pytest tests/ -v --deselect tests/test_security_gate.py::SecurityGateIntegrationTestCase
```

Expected: context is `kind-scs`; sandbox + falco pods Running; full test
suite passes (the deselected class needs local Docker/Trivy images - run
it too if those images exist locally).

```bash
python monitoring/attack_lab.py --report monitoring/reports/attack-lab-report.json
type monitoring\reports\attack-lab-report.json
```

Expected: "6/6 scenarios passed; chain intact". This is the offline
integration rehearsal: real detector + real response engine, dry-run.

## Step 2 - Start the continuous collector (dry-run first)

WARNING: starts a long-running process writing alert/incident logs. It
plans responses but does NOT touch the cluster while --dry-run is set.

```bash
kubectl logs -n monitoring -l app.kubernetes.io/name=falco -f | python -m monitoring.collector --dry-run
```

Leave this terminal open. Open a second terminal for Step 3.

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
kubectl logs -n monitoring -l app.kubernetes.io/name=falco -f | python -m monitoring.collector
```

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
live, incident count >= 3, audit chain intact, investigation cases list
the exec events with MITRE techniques, AI analysis card shows records
after running:

```bash
python -m ai.analysis
```

## If something fails

- Collector prints nothing: Falco rule set may not be loaded;
  `kubectl get cm -n monitoring` and re-apply monitoring/falco-rules/.
- Response fails mid-way: incident shows `response_failed` plus a
  rollback step; the pod is restored automatically. Paste the incident
  JSON to me.
- Stale-timestamp errors: the Falco clock vs laptop clock differ;
  detection still records the event observationally.
