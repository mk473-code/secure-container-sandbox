# Phase 2 - Staged Rebuild Plan

This plan rebuilds Phase 2 in small, tested stages. It is based on the project
owner's engineering specification (17 Nov 2026) and replaces the earlier
single-shot attempt, which is preserved in the archived local copy and in
draft PR #1.

## Ground rules (from the project spec)

- The goal is a fully working platform, not a demo or mock-up: real events
  through the real detection, response and dashboard pipeline. Controlled
  test inputs only ever exercise the real pipeline; nothing simulated counts
  as a working feature. Anything not verified end to end stays marked
  unfinished.
- Phase 1 is frozen. Its seven modules and the dashboard stay intact; existing
  code changes only when Phase 2 integration, reliability or security needs it.
- No fake features, fake alerts, fake cloud responses or fabricated results.
- Everything must run on an 8 GB Windows 11 laptop with Docker Desktop and the
  existing Kind cluster. Lightweight components only; JSONL storage where suitable.
- Local mode must work without AWS. AWS features stay optional.
- Credentials never enter source code.
- Every stage lands as its own pull request and is tested before the next begins.
- AI stays advisory-only and never executes or overrides security decisions.

## Stage map

The eight target layers from the spec, delivered in ten stages:

1. **Safety net and baseline.** Recovery point, recorded test baseline, CI so
   every later stage shows verified results. (This stage.)
2. **Reliable detection (Layer 4).** Event normalization, severity
   classification, deduplication, fresh-event identification, workload
   correlation. Historical alerts can never trigger new responses.
3. **End-to-end incident flow (Layer 5).** Detection -> validation -> workload
   identity -> risk -> policy -> isolation (authorized only) -> replacement ->
   verification -> incident record. Fail closed, allowlists, dry-run, timeouts,
   duplicate prevention, rollback.
4. **Supply chain (Layer 1 + 2).** SBOM, dependency scanning, secret scanning,
   image integrity/signing where feasible, Dockerfile and runtime config checks.
5. **Kubernetes hardening (Layer 3).** NetworkPolicies, RBAC validation,
   Pod Security checks, policy-as-code, posture assessment. Permitted and denied
   paths both tested.
6. **Investigation centre (spec 4B/4C/4D).** Incident timelines, evidence,
   MITRE ATT&CK mapping, tamper-evident hash-chained audit log, JSON/CSV/PDF
   exports.
7. **Dashboard (Layer 8).** Real backend integration, auto refresh, search and
   filters, incident details, analytics, honest live-vs-historical indicators.
8. **AI and optional cloud (Layers 6 + 7).** Advisory AI reports with
   deterministic fallback; optional S3 archival and CloudWatch with clear
   configured/connected/synchronized states.
9. **Attack lab and measurements (spec 5 + 6).** Safe simulations with recorded
   expected/actual detection, full test suite, real latency/resource benchmarks.
10. **Docs and demo (spec 10 + 13).** README, architecture, reports, known
    limitations, repeatable viva demonstration.

## Explicitly out of scope without new approval

- Merging any pull request.
- Changing the laptop working copy, the Kind cluster, Falco or AWS resources.
- Paid services of any kind.
