# Local notification plans, not delivery

This milestone implements a disabled-by-default local outbox and rule evaluation.
It does not implement email, webhooks or any external delivery transport. Nothing
in this feature contacts another person/service, configures a recipient or grants
permission for future disclosure. Outbox presence is never a delivery receipt.

`policies/phase2.json` includes:

```json
"notifications": {
  "enabled": false,
  "rules": ["critical_detection", "response_failed", "recovery_complete"]
}
```

An operator can change `enabled` to true in their reviewed local policy to retain
plans after the worker has durably written incident and final audit evidence.
Only those three rules and boolean `enabled` are accepted. Destinations, transport
options and credentials are refused. No notification is generated retroactively
by reading historical incident logs or by an API read.

Critical detections may produce a local plan even in dry-run, explicitly labeled
`dry_run_evidence`. Failure/recovery plans require a non-dry-run result. The
summary contains only a fixed sentence and incident ID, not raw event output,
notes, shell commands or tokens. A response-complete plan reports retained
verification, not proof that the workload is currently healthy.

Each incident/rule/dry-run combination has a stable ID. A process-safe lock and
durable claims deduplicate local queue writes. If a write is interrupted, its
processing claim is not automatically retried or cleared. Read-only inspection
exposes unresolved claims. As with core evidence, there is no atomic transaction
across JSONL and SQLite. Outbox failure is reported separately and must not make a
completed response look rejected or invite a replay. Existing storage caps apply;
there is no automatic outbox deletion.

The authenticated `/api/v2/notifications` read (analyst/admin) returns retained
plans, explicit `transport_implemented=false`, `external_sends=0` and unresolved
claims. The console's "Inspect local notification plans" button only reads it.
No send, ack-as-delivered, destination or retry endpoint exists.

Future transport execution is separate work: approved recipient/destination,
permitted content, secret storage, bounded retry, idempotent delivery and genuine
receipts must be designed and tested before enabling any send. Local plan tests
must never be described as email/webhook integration tests or successful delivery.
