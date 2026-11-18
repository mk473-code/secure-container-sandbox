import io
import unittest
from contextlib import redirect_stderr
from unittest import mock

from monitoring import falco_docker_source as src


class CriPayloadTest(unittest.TestCase):
    def test_full_json_record(self):
        line = ('2026-11-18T03:00:00.000000000Z stdout F '
                '{"rule":"Sandbox Shell Spawned","priority":"CRITICAL"}\n')
        self.assertEqual(
            src.cri_payload(line),
            '{"rule":"Sandbox Shell Spawned","priority":"CRITICAL"}')

    def test_partial_record_dropped(self):
        line = '2026-11-18T03:00:00.000000000Z stdout P {"rule":"x"'
        self.assertIsNone(src.cri_payload(line))

    def test_tail_header_dropped(self):
        self.assertIsNone(src.cri_payload('==> /var/log/pods/x/0.log <=='))
        self.assertIsNone(src.cri_payload(''))
        self.assertIsNone(src.cri_payload('garbage'))

    def test_non_json_content_dropped(self):
        line = '2026-11-18T03:00:00.000000000Z stderr F I1118 log line'
        self.assertIsNone(src.cri_payload(line))


class ListFalcoLogsTest(unittest.TestCase):
    def test_filters_falco_pods_in_namespace(self):
        uid = "46929f4be338176090207890bf5b6f78"
        listing = ("monitoring_falco-6cftw_" + uid + "\n"
                   "kube-system_etcd_x\n"
                   "monitoring_falco-rules_cm\n")
        with mock.patch.object(src.subprocess, "run") as run:
            run.return_value = mock.Mock(stdout=listing)
            paths = src.list_falco_logs("scs-worker")
        self.assertEqual(paths, [
            "/var/log/pods/monitoring_falco-6cftw_" + uid + "/falco/0.log"])
        run.assert_called_once_with(
            ["docker", "exec", "scs-worker", "ls", "/var/log/pods"],
            capture_output=True, text=True, check=True)

    def test_no_match_returns_empty(self):
        with mock.patch.object(src.subprocess, "run") as run:
            run.return_value = mock.Mock(stdout="kube-system_etcd_x\n")
            self.assertEqual(src.list_falco_logs("scs-worker"), [])


class StreamTest(unittest.TestCase):
    def _run_stream(self, lines, exit_code=0):
        fake_stdout = io.StringIO("".join(lines))
        proc = mock.Mock()
        proc.stdout = fake_stdout
        proc.wait.return_value = exit_code
        printed = io.StringIO()
        with mock.patch.object(src.subprocess, "Popen",
                               return_value=proc) as popen, \
                mock.patch("sys.stdout", printed):
            code = src.stream("scs-worker", ["/var/log/pods/p/falco/0.log"])
        return code, printed.getvalue(), popen

    def test_emits_only_json_payloads_flushed(self):
        code, out, popen = self._run_stream([
            'ts stdout F {"rule":"a"}\n',
            '==> header <==\n',
            'ts stdout P {"partial":\n',
            'ts stderr F {"rule":"b"}\n'])
        self.assertEqual(code, 0)
        self.assertEqual(out, '{"rule":"a"}\n{"rule":"b"}\n')
        cmd = popen.call_args[0][0]
        self.assertEqual(cmd[:4], ["docker", "exec", "scs-worker", "stdbuf"])
        self.assertIn("-F", cmd)

    def test_partial_records_reported_on_stderr(self):
        err = io.StringIO()
        fake_stdout = io.StringIO('ts stdout P {"partial":\n')
        proc = mock.Mock()
        proc.stdout = fake_stdout
        proc.wait.return_value = 0
        with mock.patch.object(src.subprocess, "Popen", return_value=proc), \
                mock.patch("sys.stdout", io.StringIO()), \
                redirect_stderr(err):
            src.stream("scs-worker", ["/x"])
        self.assertIn("dropped 1 CRI partial", err.getvalue())

    def test_propagates_exit_code(self):
        code, _out, _popen = self._run_stream([], exit_code=1)
        self.assertEqual(code, 1)


class MainTest(unittest.TestCase):
    def test_no_logs_is_error(self):
        with mock.patch.object(src, "list_falco_logs", return_value=[]), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(src.main(["--node", "scs-worker"]), 1)


if __name__ == "__main__":
    unittest.main()
