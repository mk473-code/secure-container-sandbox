"""Synthetic tests of diagnostic safety/restore, not live cluster evidence."""
import importlib.util
import io
from contextlib import redirect_stdout
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import yaml

spec = importlib.util.spec_from_file_location("falco_diag", Path(__file__).resolve().parents[1] / "scripts" / "falco-metrics-diagnostic.py")
diag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diag)

REAL_IDENTITIES = diag.identities
REAL_MOUNTS = diag.verify_mounts
REAL_SIGNAL = diag.signal_worker

ORIGINAL = "priority: warning\njson_output: true\nwebserver:\n  enabled: true\n  listen_port: 8765\n  prometheus_metrics_enabled: false\nmetrics:\n  enabled: false\nrules_files: [/etc/falco/rules.d]\nwatch_config_files: false\n"
BEFORE = {"falco-test": {"ready": True, "instance_id": "a", "applied_generation": 1}}


class DiagnosticTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.backup = Path(self.tmp.name) / "configmaps.json"
        self.backup.write_text(json.dumps({"items": [
            {"kind": "ConfigMap", "metadata": {"name": "falco", "namespace": "monitoring"}, "data": {"falco.yaml": ORIGINAL}},
            {"kind": "ConfigMap", "metadata": {"name": "falco-rules", "namespace": "monitoring"}, "data": {"sandbox-rules.yaml": "synthetic rules"}}]}))

        self.targets = {"falco-test": {"node": "scs-worker", "cid": "a"*64, "pid": 10, "start": "3"}}
        for name in ("identities", "verify_mounts", "signal_worker"):
            patcher = mock.patch.object(diag, name, return_value=self.targets if name == "identities" else None)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_instrument_changes_only_metrics_and_endpoint(self):
        after = yaml.safe_load(diag.instrument(ORIGINAL))
        old = yaml.safe_load(ORIGINAL)
        self.assertEqual(after["priority"], "warning")
        self.assertEqual(after["rules_files"], old["rules_files"])
        self.assertFalse(after["metrics"]["output_rule"])
        self.assertEqual(after["metrics"]["output_file"], "")
        self.assertTrue(after["metrics"]["kernel_event_counters_enabled"])
        for key in ("metrics", "webserver"):
            after.pop(key)
            old.pop(key)
        self.assertEqual(after, old)

    def test_invalid_backup_or_disabled_watcher_refuses(self):
        self.backup.write_text('{}')
        with self.assertRaises(ValueError):
            diag.load_backup(self.backup)
        with self.assertRaises(ValueError):
            diag.instrument(ORIGINAL.replace("watch_config_files: false", "watch_config_files: true"))

    def test_patch_optimistic_tests_and_stdin(self):
        config = {"metadata": {"resourceVersion": "7"}, "data": {"falco.yaml": ORIGINAL}}
        changed = diag.instrument(ORIGINAL)
        after = {"data": {"falco.yaml": changed}}
        with mock.patch.object(diag, "get_config", side_effect=[config, after]), mock.patch.object(diag, "query") as query:
            diag.replace_config(ORIGINAL, changed)
        patch = json.loads(query.call_args.kwargs["payload"])
        self.assertEqual(patch[0]["op"], "test")
        self.assertEqual(patch[1]["value"], ORIGINAL)
        self.assertEqual(patch[2]["path"], "/data/falco.yaml")
        self.assertIn("-i", diag.BASE)

    def test_concurrent_edit_no_write(self):
        with mock.patch.object(diag, "get_config", return_value={"data": {"falco.yaml": "other"}}), mock.patch.object(diag, "query") as query:
            with self.assertRaisesRegex(RuntimeError, "concurrently"):
                diag.replace_config(ORIGINAL, "new")
            query.assert_not_called()

    def test_existing_journal_never_overwritten(self):
        journal = self.backup.with_name("metrics-diagnostic-journal.json")
        journal.write_text("preserve")
        with mock.patch.object(diag, "get_config", return_value={"data": {"falco.yaml": ORIGINAL}}), mock.patch.object(diag, "pod_status", return_value=BEFORE), mock.patch.object(diag, "replace_config") as replace:
            with self.assertRaises(FileExistsError):
                diag.run(self.backup, 10)
            replace.assert_not_called()
        self.assertEqual(journal.read_text(), "preserve")

    def test_failure_after_mutation_calls_restore_and_preserves_backup(self):
        raw = self.backup.read_bytes()
        with mock.patch.object(diag, "get_config", return_value={"data": {"falco.yaml": ORIGINAL}}), mock.patch.object(diag, "pod_status", return_value=BEFORE), mock.patch.object(diag, "replace_config"), mock.patch.object(diag, "wait_reload", side_effect=RuntimeError("reload failed")), mock.patch.object(diag, "restore") as restore:
            with self.assertRaisesRegex(RuntimeError, "reload failed"):
                diag.run(self.backup, 10)
            restore.assert_called_once()
        self.assertEqual(self.backup.read_bytes(), raw)
        state = json.loads(self.backup.with_name("metrics-diagnostic-journal.json").read_text())
        self.assertEqual(state["original"], ORIGINAL)

    def test_restore_exact_yaml_and_refuses_changed_backup(self):
        original, digest = diag.load_backup(self.backup)
        changed = diag.instrument(original)
        journal_path = self.backup.with_name("metrics-diagnostic-journal.json")
        journal_path.write_text(json.dumps({"backup": str(self.backup), "backup_sha256": digest,
            "original": original, "instrumented": changed, "before_apply": BEFORE, "targets": self.targets}))
        with mock.patch.object(diag, "get_config", return_value={"data": {"falco.yaml": changed}}), mock.patch.object(diag, "pod_status", return_value=BEFORE), mock.patch.object(diag, "replace_config") as replace, mock.patch.object(diag, "wait_reload") as wait:
            diag.restore(journal_path)
            replace.assert_called_once_with(changed, original)
            wait.assert_called_once_with(BEFORE, worker_only=True)
        self.assertTrue(json.loads(journal_path.read_text())["restored"])
        self.backup.write_text(self.backup.read_text() + " ")
        with self.assertRaisesRegex(RuntimeError, "backup changed"):
            diag.restore(journal_path)

    def test_unreachable_sensor_does_not_block_restore_write(self):
        original, digest = diag.load_backup(self.backup)
        changed = diag.instrument(original)
        journal_path = self.backup.with_name("metrics-diagnostic-journal.json")
        journal_path.write_text(json.dumps({"backup": str(self.backup), "backup_sha256": digest,
            "original": original, "instrumented": changed, "before_apply": BEFORE, "targets": self.targets}))
        with mock.patch.object(diag, "get_config", return_value={"data": {"falco.yaml": changed}}), mock.patch.object(diag, "pod_status", side_effect=RuntimeError("sensor unavailable")), mock.patch.object(diag, "replace_config") as replace, mock.patch.object(diag, "wait_reload"):
            diag.restore(journal_path)
            replace.assert_called_once_with(changed, original)

    def test_exec_test_runs_once_after_baseline_and_restores(self):
        calls = []
        def query(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("get", "pods"):
                return json.dumps({"items": [{"metadata": {"name": "falco-test"},
                                             "spec": {"nodeName": "scs-worker"}}]})
            if args[:2] == ("get", "--raw"):
                return "falco_n_evts 12\n"
            if args[0] == "exec":
                return "uid=100(appuser)\n"
            self.fail("unexpected query")
        with mock.patch.object(diag, "get_config", return_value={"data": {"falco.yaml": ORIGINAL}}), mock.patch.object(diag, "pod_status", return_value=BEFORE), mock.patch.object(diag, "replace_config"), mock.patch.object(diag, "wait_reload"), mock.patch.object(diag, "restore") as restore, mock.patch.object(diag, "query", side_effect=query), mock.patch.object(diag.time, "monotonic", side_effect=[0, 0, 200]), mock.patch.object(diag.time, "sleep"), redirect_stdout(io.StringIO()) as out:
            diag.run(self.backup, 120, exec_test=True)
        self.assertEqual(calls[-1], ("exec", "-n", "secure-container-sandbox", "deploy/secure-container-sandbox", "--", "sh", "-c", "id"))
        self.assertEqual(sum(c[0] == "exec" for c in calls), 1)
        self.assertEqual(calls[1][0:2], ("get", "--raw"))
        self.assertIn("uid=100(appuser)", out.getvalue())
        restore.assert_called_once()

    def test_projection_must_match_before_return(self):
        with mock.patch.object(diag, "node_read", side_effect=["old", "desired"]), mock.patch.object(diag.time, "sleep") as sleep:
            REAL_MOUNTS("desired", self.targets)
            sleep.assert_called_once()

    def test_changed_identity_refuses_signal(self):
        with mock.patch.object(diag, "identities", return_value={}), mock.patch.object(diag, "node_read") as read:
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                REAL_SIGNAL(self.targets)
            read.assert_not_called()

    def test_signal_is_worker_only_and_guarded(self):
        with mock.patch.object(diag, "node_read") as read:
            REAL_SIGNAL(self.targets)
            args = read.call_args.args
            self.assertEqual(args[:3], ("scs-worker", "sh", "-c"))
            self.assertIn("SigCgt", args[3])
            self.assertIn("kill -HUP", args[3])
            self.assertIn("/cmdline", args[3])
            self.assertEqual(args[-2:], ("10", "3"))

    def test_identity_checks_handler_and_exact_argv(self):
        pod = {"metadata": {"name": "falco-test"}, "spec": {"nodeName": "scs-worker"}, "status": {"containerStatuses": [{"name": "falco", "state": {"running": {}}, "containerID": "containerd://"+"a"*64}]}}
        stat = "10 (falco) " + " ".join(["0"]*19+["3"]+["0"]*4)
        for cmd, mask in (("/usr/bin/falco\0", "1"), ("/bin/sh\0", "1"), ("/usr/bin/falco\0", "0")):
            with mock.patch.object(diag, "query", return_value=json.dumps({"items": [pod]})), mock.patch.object(diag, "node_read", side_effect=[json.dumps({"info": {"pid": 10}}), cmd, stat, "SigCgt:\t"+mask]):
                if cmd.startswith("/usr/bin/falco") and mask == "1":
                    self.assertEqual(REAL_IDENTITIES(), self.targets)
                else:
                    with self.assertRaises(RuntimeError):
                        REAL_IDENTITIES()

    def test_readiness_requires_new_applied_generation(self):
        unchanged = BEFORE
        applied = {"falco-test": {"ready": True, "instance_id": "a", "applied_generation": 2}}
        with mock.patch.object(diag, "pod_status", side_effect=[unchanged, applied]), mock.patch.object(diag.time, "sleep") as sleep:
            self.assertEqual(diag.wait_reload(BEFORE), applied)
            sleep.assert_called_once()


if __name__ == "__main__":
    unittest.main()
