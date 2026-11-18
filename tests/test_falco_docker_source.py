"""CRI fixtures are synthetic; real Docker/Kind acceptance is separate."""
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
from monitoring import falco_docker_source as src

CID = "a" * 64
UID = "11111111-2222-3333-4444-555555555555"
PATH = f"/var/log/pods/monitoring_falco-test_{UID}/falco/4.log"


def container(**changes):
    c = {"id": CID, "state": "CONTAINER_RUNNING", "metadata": {"name": "falco", "attempt": 4},
         "labels": {"io.kubernetes.pod.namespace": "monitoring",
                    "io.kubernetes.pod.name": "falco-test", "io.kubernetes.pod.uid": UID}}
    c.update(changes)
    return c



class DiscoveryTest(unittest.TestCase):
    def run_discovery(self, containers=None):
        with mock.patch.object(src, "docker_read", side_effect=[
                json.dumps({"containers": containers if containers is not None else [container()]}),
                ""]) as read:
            value = src.discover("scs-worker")
            return value, read.call_args_list

    def test_actual_dashed_uid_shape_and_nonzero_attempt(self):
        selected, calls = self.run_discovery()
        self.assertEqual(selected, (CID, PATH))
        self.assertEqual(calls[1], mock.call("scs-worker", "test", "-r", PATH))

    def test_filters_sidecar_wrong_namespace_and_stopped(self):
        other = container(labels={"io.kubernetes.pod.namespace": "other"})
        value, _ = self.run_discovery([container(), other,
            container(metadata={"name": "falcoctl-artifact-install"}),
            container(state="CONTAINER_EXITED")])
        self.assertEqual(value, (CID, PATH))

    def test_missing_and_ambiguous_fail_closed(self):
        for containers in ([], [container(), container()]):
            with self.subTest(containers=containers), self.assertRaises(src.SourceError):
                self.run_discovery(containers)

    def test_invalid_metadata_and_path_traversal_fail_closed(self):
        for change in ({"metadata": {"name": "falco", "attempt": -1}},
                       {"metadata": {"name": "falco", "attempt": "4"}},
                       {"labels": {"io.kubernetes.pod.namespace": "monitoring",
                                   "io.kubernetes.pod.name": "falco-../../bad",
                                   "io.kubernetes.pod.uid": UID}}):
            with self.subTest(change=change), self.assertRaises(src.SourceError):
                self.run_discovery([container(**change)])

    def test_docker_read_cancel_kills_child(self):
        cancel = threading.Event()
        cancel.set()
        src._DISCOVERY_CONTEXT.cancel = cancel
        proc = mock.Mock()
        proc.poll.return_value = None
        with mock.patch.object(src.subprocess, "Popen", return_value=proc) as popen:
            try:
                with self.assertRaisesRegex(src.SourceError, "cancelled"):
                    src.docker_read("node", "crictl", "ps")
                proc.kill.assert_called_once()
                proc.communicate.assert_called_once_with(timeout=2)
                self.assertEqual(popen.call_args.args[0], ["docker", "exec", "node", "crictl", "ps"])
                self.assertNotIn("shell", popen.call_args.kwargs)
            finally:
                del src._DISCOVERY_CONTEXT.cancel

    def test_setup_failure_is_fatal78(self):
        with mock.patch.object(src, "discover", side_effect=src.SourceError("missing")), \
                mock.patch.object(src.signal, "signal"), redirect_stderr(io.StringIO()):
            self.assertEqual(src.main(["--node", "worker"]), 78)


class PayloadTest(unittest.TestCase):
    def test_full_json_only(self):
        self.assertEqual(src.cri_payload('ts stdout F {"rule":"test"}\n'), '{"rule":"test"}')
        for line in ('ts stdout P {"rule":', 'ts stderr F startup', '==> header <==', ''):
            self.assertIsNone(src.cri_payload(line))


class ProcessStreamTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fake docker path ")
        self.root = Path(self.tmp.name)
        script = self.root / "fake docker.py"
        script.write_text('''import sys,time
# Fake Docker executable exercises real subprocess argv and pipe handling.
args=sys.argv[1:]
if args[:2] != ['exec','worker']:
    sys.exit(9)
if args[2:6] != ['stdbuf','-oL','tail','-n']:
    sys.exit(10)
path=args[-1]
if path.endswith('dead.log'):
    sys.exit(7)
if path.endswith('4.log'):
    print('ts stdout F {"rule":"first"}',flush=True)
    time.sleep(0.3)
    print('ts stdout F {"rule":"later"}',flush=True)
else:
    if args[6] != '+1':
        sys.exit(11)
    print('ts stdout F {"rule":"replacement"}',flush=True)
time.sleep(30)
''')
        self.patch = mock.patch.object(src, "DOCKER", [sys.executable, str(script)])
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_real_subprocess_switches_attempt_and_cleans_up(self):
        stop = threading.Event()
        watchdog = threading.Timer(5, stop.set)
        watchdog.start()
        original_tail = src.Tail
        tails = []
        def factory(*args, **kwargs):
            t = original_tail(*args, **kwargs)
            tails.append(t)
            return t
        class Sink(io.StringIO):
            def write(self, value):
                result = super().write(value)
                if 'replacement' in value:
                    stop.set()
                return result
        sink = Sink()
        try:
            with mock.patch.object(src, "discover", side_effect=lambda *_: (
                    ("b" * 64, PATH.replace("4.log", "5.log")) if "first" in sink.getvalue()
                    else (CID, PATH))), \
                    mock.patch.object(src, "Tail", side_effect=factory), \
                    redirect_stdout(sink), redirect_stderr(io.StringIO()):
                self.assertEqual(src.stream("worker", (CID, PATH), should_stop=stop.is_set,
                                            recheck_seconds=0.1), 0)
            self.assertIn('first', sink.getvalue())
            self.assertIn('replacement', sink.getvalue())
            self.assertEqual(len(tails), 2)
            self.assertTrue(all(t.proc.poll() is not None for t in tails))
        finally:
            stop.set()
            watchdog.cancel()
            for t in tails:
                t.close()

    def test_dead_stream_exits_loudly(self):
        with self.assertRaisesRegex(src.SourceError, 'code 7'):
            src.stream("worker", (CID, PATH.replace("4.log", "dead.log")), recheck_seconds=60)

    def test_runtime_discovery_failure_keeps_tail_and_reports_degraded(self):
        stop = threading.Event()
        timer = threading.Timer(0.8, stop.set)
        timer.start()
        sink = io.StringIO()
        try:
            with mock.patch.object(src, "discover", side_effect=src.SourceError("runtime timeout")), \
                    redirect_stdout(sink), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(src.stream("worker", (CID, PATH),
                    should_stop=stop.is_set, recheck_seconds=0.1), 0)
            self.assertIn("first", sink.getvalue())
            self.assertIn("DEGRADED", err.getvalue())
            self.assertIn("current attempt unverified", err.getvalue())
        finally:
            timer.cancel()

    def test_slow_rediscovery_does_not_block_event_delivery(self):
        stop = threading.Event()
        waiting = threading.Event()
        release = threading.Event()
        timer = threading.Timer(5, stop.set)
        timer.start()
        def slow_discover(*_):
            waiting.set()
            release.wait(3)
            return (CID, PATH)
        class Sink(io.StringIO):
            def write(self, value):
                out = super().write(value)
                if "later" in value:
                    stop.set()
                return out
        sink = Sink()
        try:
            with mock.patch.object(src, "discover", side_effect=slow_discover), \
                    redirect_stdout(sink), redirect_stderr(io.StringIO()):
                src.stream("worker", (CID, PATH), should_stop=stop.is_set, recheck_seconds=0)
            self.assertIn("later", sink.getvalue())
            self.assertTrue(waiting.is_set())
        finally:
            release.set()
            timer.cancel()


if __name__ == "__main__":
    unittest.main()
