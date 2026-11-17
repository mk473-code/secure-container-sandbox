import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('observe_metrics', Path(__file__).parents[1] / 'scripts' / 'observe-falco-metrics.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ObservationTests(unittest.TestCase):
    def test_numeric_only(self):
        text = 'falcosecurity_scap_n_evts_total 100\nfalcosecurity_evt_hostname_info{hostname="private"} 1\nfalcosecurity_falco_memory_rss_bytes 123\n'
        self.assertEqual(m.parse_metrics(text), {'falcosecurity_scap_n_evts_total': 100, 'falcosecurity_falco_memory_rss_bytes': 123})

    def test_rule_allowlist_discards_other_labels(self):
        text = 'falcosecurity_falco_rules_matches_total{priority="4",rule_name="Sandbox Shell Spawned",source="syscall",secret="private"} 2\n'
        self.assertEqual(m.parse_metrics(text), {'rule:Sandbox Shell Spawned': 2})

    def test_unrelated_rule_omitted(self):
        self.assertEqual(m.parse_metrics('falcosecurity_falco_rules_matches_total{rule_name="Other rule"} 1'), {})

    def test_nonfinite_rejected(self):
        for v in ('NaN', '+Inf', '-1'):
            with self.assertRaises(ValueError):
                m.parse_metrics('falcosecurity_scap_n_evts_total ' + v)

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError):
            m.parse_metrics('falcosecurity_scap_n_evts_total 1\nfalcosecurity_scap_n_evts_total 2')

    def test_labels_on_global_counter_not_silently_aggregated(self):
        self.assertEqual(m.parse_metrics('falcosecurity_scap_n_evts_total{source="syscall"} 1'), {})

    def test_missing_not_zero(self):
        s = m.summarize([])['scs-worker']
        self.assertEqual(s['counter_deltas'], {})
        self.assertIn('falcosecurity_scap_n_evts_total', s['missing_numeric_metrics'])

    def test_reset_not_negative_delta(self):
        rows = [{'nodes': {n: {'metrics': {'falcosecurity_scap_n_evts_total': v}}
                 for n in ('scs-worker', 'scs-control-plane')}} for v in (100, 5)]
        self.assertIsNone(m.summarize(rows)['scs-worker']['counter_deltas']['falcosecurity_scap_n_evts_total'])

    def test_deadline_prevents_read(self):
        with patch.object(m.time, 'monotonic', return_value=200), patch.object(m.p, 'read') as read:
            with self.assertRaises(ValueError):
                m.bounded_read(['kubectl'], 180)
            read.assert_not_called()

    def test_restore_refuses_unrelated_change(self):
        with patch.object(m, 'current_manifest', return_value='other'), patch.object(m, 'upgrade') as upgrade:
            with self.assertRaises(ValueError):
                m.restore(Path('.'), 'original', 'diagnostic')
            upgrade.assert_not_called()

    def test_failed_preflight_does_not_mutate(self):
        with tempfile.TemporaryDirectory() as td, patch.object(sys, 'argv', ['observe', '--snapshot-directory', td]), patch.object(m, 'verify_files', side_effect=ValueError()), patch.object(m, 'upgrade') as upgrade, patch('builtins.print'):
            self.assertEqual(m.main(), 1)
            upgrade.assert_not_called()
            outcome = json.loads((Path(td) / 'numeric-summary.json').read_text())
            self.assertFalse(outcome['sensor_change_attempted'])

    def test_restore_only_runs_finally(self):
        with tempfile.TemporaryDirectory() as td, patch.object(sys, 'argv', ['observe', '--snapshot-directory', td, '--restore-only']), patch.object(m, 'verify_files', return_value=('original', 'diagnostic')), patch.object(m, 'restore', return_value=True) as restore, patch('builtins.print'):
            self.assertEqual(m.main(), 0)
            restore.assert_called_once()
            self.assertTrue(json.loads((Path(td) / 'numeric-summary.json').read_text())['original_config_restored_and_sensors_ready'])

    def test_failed_restore_marks_attention(self):
        with tempfile.TemporaryDirectory() as td, patch.object(sys, 'argv', ['observe', '--snapshot-directory', td, '--restore-only']), patch.object(m, 'verify_files', return_value=('original', 'diagnostic')), patch.object(m, 'restore', side_effect=ValueError()), patch('builtins.print'):
            self.assertEqual(m.main(), 1)
            self.assertTrue(json.loads((Path(td) / 'numeric-summary.json').read_text())['cleanup_needs_attention'])

    def test_enable_failure_still_restores(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / 'state.json').write_text(json.dumps({'release': {}, 'sensors': []}))
            def fake_read(argv, **kwargs):
                if 'list' in argv: return '[{}]'
                if 'configmap' in argv: return '{"data":{"falco.yaml":"baseline"}}'
                if 'version' in argv: return 'v4.3.0'
                raise AssertionError(argv)
            with patch.object(sys, 'argv', ['observe', '--snapshot-directory', td]), patch.object(m, 'verify_files', return_value=('original', 'diagnostic')), patch.object(m, 'current_manifest', return_value='original'), patch.object(m.p, 'config_text', return_value='baseline'), patch.object(m.p, 'read', side_effect=fake_read), patch.object(m, 'sensors', return_value={}), patch.object(m, 'app_identity', return_value=[]), patch.object(m, 'upgrade', side_effect=ValueError()), patch.object(m, 'restore', return_value=True) as restore, patch('builtins.print'):
                self.assertEqual(m.main(), 1)
                restore.assert_called_once()
                result = json.loads((Path(td) / 'numeric-summary.json').read_text())
                self.assertTrue(result['original_config_restored_and_sensors_ready'])
                self.assertEqual(result['unverified_stage'], 'enable_metrics')

    def test_restore_never_reuses_metrics_values(self):
        with patch.object(m.p, 'read', return_value='') as read:
            m.upgrade(Path('/tmp/private'))
            argv = read.call_args.args[0]
            self.assertIn('--reset-values', argv)
            self.assertNotIn('--reuse-values', argv)
            self.assertFalse(any('overlay' in x for x in argv))
            self.assertIn('--wait=hookOnly', argv)


if __name__ == '__main__':
    unittest.main()
