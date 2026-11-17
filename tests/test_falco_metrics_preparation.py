import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('prepare_falco_metrics', Path(__file__).parents[1] / 'scripts' / 'prepare-falco-metrics.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def manifest(metrics=''):
    return ('kind: ConfigMap\ndata:\n  falco.yaml: |-\n    priority: warning\n' + metrics +
            '    webserver:\n      prometheus_metrics_enabled: ' + ('true' if metrics else 'false') +
            '\n---\nkind: DaemonSet\nspec:\n  template:\n    metadata:\n      annotations:\n        checksum/config: ' + ('a' if metrics else 'b') * 64 + '\n')


METRICS = '''    metrics:
      convert_memory_to_mb: true
      enabled: true
      include_empty_values: true
      interval: 30s
      jemalloc_stats_enabled: false
      kernel_event_counters_enabled: true
      kernel_event_counters_per_cpu_enabled: false
      kernel_iter_event_counters_enabled: false
      libbpf_stats_enabled: false
      output_file: ""
      output_rule: false
      plugins_metrics_enabled: true
      resource_utilization_enabled: true
      rules_counters_enabled: true
      state_counters_enabled: true
'''


class MetricsPreparationTests(unittest.TestCase):
    def test_exact_diff(self):
        m.validate_diff(manifest(), manifest(METRICS))

    def test_reject_rule_change(self):
        with self.assertRaises(ValueError):
            m.validate_diff(manifest(), manifest(METRICS).replace('priority: warning', 'priority: info'))

    def test_reject_new_resource(self):
        with self.assertRaises(ValueError):
            m.validate_diff(manifest(), manifest(METRICS) + '---\nkind: Service\n')

    def test_reject_privilege_change(self):
        with self.assertRaises(ValueError):
            m.validate_diff(manifest(), manifest(METRICS) + 'privileged: true\n')

    def test_reject_expensive_metrics(self):
        with self.assertRaises(ValueError):
            m.validate_diff(manifest(), manifest(METRICS.replace('libbpf_stats_enabled: false', 'libbpf_stats_enabled: true')))

    def test_reject_file_output(self):
        with self.assertRaises(ValueError):
            m.validate_diff(manifest(), manifest(METRICS.replace('output_file: ""', 'output_file: /tmp/stats')))

    def test_reject_unknown_metric(self):
        with self.assertRaises(ValueError):
            m.validate_diff(manifest(), manifest(METRICS + '      unknown: true\n'))

    def test_reject_already_enabled_baseline(self):
        with self.assertRaises(ValueError):
            m.validate_diff(manifest(METRICS), manifest(METRICS))

    def test_command_failure_never_prints_stderr(self):
        with patch.object(m.subprocess, 'run', return_value=m.subprocess.CompletedProcess([], 1, b'', b'secret')):
            with self.assertRaisesRegex(ValueError, '^command failed or returned too much data$'):
                m.read(['helm'])

    def test_helm4_list_has_no_removed_all_flag(self):
        for filename in ('prepare-falco-metrics.py', 'observe-falco-metrics.py'):
            text = (Path(spec.origin).parent / filename).read_text()
            self.assertNotIn("['list', '--all'", text)
            self.assertIn("['list', '--filter', '^falco$'", text)

    def test_no_helm_mutation(self):
        text = Path(spec.origin).read_text()
        self.assertNotIn("['upgrade'", text)
        self.assertNotIn("['install'", text)
        self.assertFalse(m.OVERLAY['metrics']['service']['create'])
        self.assertFalse(m.OVERLAY['metrics']['serviceMonitor']['create'])


if __name__ == '__main__':
    unittest.main()
