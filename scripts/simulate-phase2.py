"""Non-destructive lab: synthetic unit-level input only, NEVER real evidence.

For genuine shell execution use the existing demo on the authorized sandbox
only after verifying the context and response safety. This script cannot
validate Falco collection or network enforcement.
"""
import json
from pathlib import Path
import sys
import tempfile
from datetime import datetime, timezone, timedelta
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase2.response import Engine

policy = json.loads(Path('policies/phase2.json').read_text())
base = {'time': datetime.now(timezone.utc).isoformat(), 'rule': 'Sandbox Shell Spawned',
        'severity': 'CRITICAL', 'namespace': 'secure-container-sandbox',
        'pod': 'lab-fixture', 'pod_uid': 'fixture-only', 'container': 'sandbox-app'}
scenarios = [('fresh_dry_run', base, 'dry_run_planned'),
             ('stale_rejected', dict(base, time=(datetime.now(timezone.utc)-timedelta(minutes=10)).isoformat()), 'stale_event'),
             ('foreign_rejected', dict(base, namespace='kube-system'), 'unknown_or_ambiguous_namespace'),
             ('warning_observed', dict(base, rule='Sandbox Package Manager Execution', severity='WARNING'), 'observed_only')]
with tempfile.TemporaryDirectory() as root:
    engine = Engine(root, policy)
    for name, e, expected in scenarios:
        try:
            actual = engine.process(e)['result']
        except ValueError as exc:
            actual = str(exc)
        print(json.dumps({'test_id': name, 'data_kind': 'synthetic_fixture', 'expected': expected, 'actual': actual,
                          'passed': actual == expected, 'genuine_detection': False, 'cluster_modified': False}))
