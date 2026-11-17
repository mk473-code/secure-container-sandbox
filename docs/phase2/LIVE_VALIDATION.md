# Laptop acceptance checklist

Do not perform a live response until dry-run checks and the supervisor's test
boundaries are agreed. Use only the existing authorized sandbox namespace.

1. Preserve local changes and confirm the branch/context. Run the read-only
   `scripts/phase2-preflight.ps1 -Context YOUR_VERIFIED_EXISTING_CONTEXT`; do not recreate Docker/Kind/Falco.
2. Run applicable tests. Leave the two parked image-availability tests alone until
   intentionally resuming that separate issue.
3. Confirm fresh genuine Falco events carry namespace, pod name, pod UID and container
   name plus full 64-hex immutable container ID. Short IDs are not proof.
   First try optional read-only `--enrich-from-cluster` with enforcement disabled;
   it requires exact live container-ID/lifetime matching. Record event and receipt timestamps. Missing UID must block enforcement.
4. Verify stale event, foreign namespace, foreign deployment, severity mismatch,
   changed UID and duplicate event all cause no cluster mutation.
5. Scan a known trusted image, retain the actual scan evidence, pin its immutable
   digest in the existing deployment and confirm all hardened settings remain.
6. Give only the trusted management worker the required context/read/scale/proxy
   rights. Dashboard and untrusted workload must remain read-only/no host socket.
7. Enable live enforcement only for the controlled demo. A genuine permitted shell
   simulation in the sandbox should trigger the rule. Confirm old pod removal,
   distinct new pod UID, direct pod /health, rollout and security controls.
8. Record timestamps and genuine result. Test failed recovery and operator restoration
   in a disposable authorized test workload before using any important service.
9. For the opt-in network policy, verify CNI support. Test authorized client->worker
   TCP5000 allowed, unlabeled client denied, worker outbound denied. A YAML apply
   succeeding is not evidence of packet enforcement. Do not label the dashboard.
10. Verify audit chain, tampering rejection and an independently stored head checkpoint.
11. Test backup restoration to a new staging directory, never over current work.
12. If AWS is used, approve costs/disclosures, inspect least-privilege scope, perform
    explicit health check/dry-run then a small confirmed upload. Record failures honestly.
13. Measure actual event-to-detection, response and recovery times, CPU/RAM/storage on
    the 8GB laptop. Record sample sizes and authorized vs malicious activity labels.

Stop on unexpected scope, identity, workload or permissions. Never run host-level
privilege escalation or attacks on external systems. Do not claim success from
screenshots alone; retain structured command results and actual event identities.
