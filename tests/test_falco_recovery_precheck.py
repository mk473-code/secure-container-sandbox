import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('recovery_check', Path(__file__).parents[1] / 'scripts' / 'check-falco-recovery.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class RecoveryPrecheckTests(unittest.TestCase):
    def test_multiple_client_objects(self):
        self.assertEqual(m.decode_objects('{"kind":"A"}\n {"kind":"B"}'), [{'kind': 'A'}, {'kind': 'B'}])

    def test_list_output(self):
        self.assertEqual(m.decode_objects('{"kind":"List","items":[{"kind":"A"}]}'), [{'kind': 'A'}])

    def test_diff_codes(self):
        for code, expected in ((0, True), (1, False)):
            with patch.object(m.subprocess, 'run', return_value=subprocess.CompletedProcess([], code, b'private diff', b'private error')):
                self.assertEqual(m.safe_diff(['kubectl']), expected)

    def test_diff_failure_not_no_drift(self):
        with patch.object(m.subprocess, 'run', return_value=subprocess.CompletedProcess([], 2, b'', b'private error')):
            with self.assertRaises(ValueError):
                m.safe_diff(['kubectl'])

    def test_external_diff_not_executed(self):
        with patch.dict(m.os.environ, {'KUBECTL_EXTERNAL_DIFF': 'unwanted'}), patch.object(m.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'', b'')) as run:
            m.safe_diff(['kubectl'])
            self.assertNotIn('KUBECTL_EXTERNAL_DIFF', run.call_args.kwargs['env'])

    def test_no_repair_path(self):
        text = Path(spec.origin).read_text()
        for verb in ("['upgrade'", "['rollback'", "['delete'", "['patch'", "['apply'", "['install'"):
            self.assertNotIn(verb, text)
        self.assertIn("'--dry-run=client'", text)
        self.assertIn("'--validate=false'", text)
        self.assertEqual(len(m.EXPECTED), 5)


if __name__ == '__main__':
    unittest.main()
