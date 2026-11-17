import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('check_falco_wiring', Path('scripts/check-falco-wiring.py'))
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)
ID = 'a' * 64


class TestFalcoWiringDiagnostic(unittest.TestCase):
    def test_exact_pid_only_from_matching_container(self):
        self.assertEqual(diag.app_pid({'status': {'id': ID}, 'info': {'pid': 124, 'env': 'SECRET'}}, ID), 124)
        with self.assertRaises(ValueError):
            diag.app_pid({'status': {'id': 'b' * 64}, 'info': {'pid': 124}}, ID)

    def test_missing_invalid_or_boolean_pid_rejected(self):
        for pid in (None, True, '124', -1, 0):
            with self.assertRaises(ValueError):
                diag.app_pid({'status': {'id': ID}, 'info': {'pid': pid}}, ID)

    def test_same_process_mount_and_exact_cgroup_identity(self):
        data = ('0::/kubepods/cri-containerd-' + ID + '.scope\n').encode()
        x = diag.cgroup_summary(data, data, ID)
        self.assertTrue(x['same_cgroup_bytes'])
        self.assertTrue(x['sensor_cgroup_contains_exact_container_id'])
        self.assertNotIn(ID, str(x))
        self.assertNotIn('kubepods', str(x))

    def test_private_cgroup_root_without_id_is_not_proof(self):
        x = diag.cgroup_summary(b'0::/\n', b'0::/\n', ID)
        self.assertTrue(x['same_cgroup_bytes'])
        self.assertFalse(x['node_cgroup_contains_exact_container_id'])

    def test_different_or_empty_mount_cannot_look_equal(self):
        x = diag.cgroup_summary(b'0::/x\n', b'', ID)
        self.assertFalse(x['same_cgroup_bytes'])
        self.assertFalse(x['sensor_host_proc_cgroup_readable'])

    def test_oversize_rejected(self):
        with self.assertRaises(ValueError):
            diag.cgroup_summary(b'x' * 65537, b'', ID)
