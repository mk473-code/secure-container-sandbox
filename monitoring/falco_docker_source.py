"""Stream current Falco CRI logs over Docker, without the Kubernetes API.

Discover the running Falco container through crictl, derive its log path
from the observed namespace/pod/UID/attempt layout, and recheck every thirty seconds so restarts cannot silently leave
the reader attached to an old attempt. Startup preflight failures stop with exit 78 rather than retrying forever;
this includes a sensor that is not running yet, not only bad configuration.
Runtime interruptions exit 1 for reconnect.
"""

import argparse
import json
import queue
import re
import signal
import subprocess
import sys
import threading
import time

DOCKER = ["docker"]
CONFIG_ERROR = 78
RECHECK_SECONDS = 30.0
COMMAND_TIMEOUT = 15
_DISCOVERY_CONTEXT = threading.local()


class SourceError(RuntimeError):
    pass


def docker_read(node, *args):
    proc = None
    try:
        proc = subprocess.Popen(DOCKER + ["exec", node, *args],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True)
        deadline = time.monotonic() + COMMAND_TIMEOUT
        while True:
            cancelled = getattr(_DISCOVERY_CONTEXT, "cancel", None)
            if cancelled is not None and cancelled.is_set():
                raise SourceError("discovery cancelled")
            try:
                out, err = proc.communicate(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() >= deadline:
                    raise SourceError("Docker discovery command timed out after 15s")
        if proc.returncode:
            raise SourceError(err[-4096:] or f"Docker command exited {proc.returncode}")
        return out
    except OSError as exc:
        raise SourceError(str(exc)) from exc
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=2)


def discover(node, namespace="monitoring", pod_prefix="falco-"):
    """Select exactly one running Falco container, never a stale log dir."""
    try:
        containers = json.loads(docker_read(
            node, "crictl", "ps", "--name", "falco", "-o", "json"))["containers"]
        matches = [c for c in containers
                   if c.get("state") == "CONTAINER_RUNNING"
                   and c.get("metadata", {}).get("name") == "falco"
                   and c.get("labels", {}).get("io.kubernetes.pod.namespace") == namespace
                   and c.get("labels", {}).get("io.kubernetes.pod.name", "").startswith(pod_prefix)]
        if len(matches) != 1:
            raise SourceError("expected exactly one running Falco container in "
                              f"{namespace} on {node}; found {len(matches)}. "
                              "Sensor may still be starting; check its state before rerunning.")
        container = matches[0]
        cid = container["id"]
        if not re.fullmatch(r"[0-9a-f]{12,64}", cid):
            raise SourceError("invalid CRI container id")
        labels = container["labels"]
        pod = labels["io.kubernetes.pod.name"]
        uid = labels["io.kubernetes.pod.uid"]
        attempt = container["metadata"]["attempt"]
        if (not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", namespace)
                or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", pod)
                or not re.fullmatch(r"[0-9a-fA-F-]{32,36}", uid)
                or type(attempt) is not int or attempt < 0):
            raise SourceError("invalid CRI log path metadata")
        path = f"/var/log/pods/{namespace}_{pod}_{uid}/falco/{attempt}.log"
        docker_read(node, "test", "-r", path)
        return cid, path
    except (KeyError, TypeError, ValueError) as exc:
        raise SourceError("invalid CRI discovery response: " + str(exc)) from exc


def cri_payload(line):
    parts = line.rstrip("\n").split(" ", 3)
    if len(parts) != 4 or parts[2] != "F":
        return None
    payload = parts[3].strip()
    return payload if payload.startswith("{") else None


class Tail:
    """Bounded stdout queue; stderr goes straight to the collector's drain."""
    def __init__(self, node, path, replay=False):
        self.proc = subprocess.Popen(
            DOCKER + ["exec", node, "stdbuf", "-oL", "tail", "-n",
                      "+1" if replay else "0", "-F", path],
            stdout=subprocess.PIPE, text=True)
        self.lines = queue.Queue(maxsize=256)
        self.closed = threading.Event()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            while not self.closed.is_set():
                try:
                    self.lines.put(line, timeout=0.2)
                    break
                except queue.Full:
                    pass
            if self.closed.is_set():
                break

    def close(self):
        self.closed.set()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2)
        self.reader.join(timeout=2)
        self.proc.stdout.close()


def stream(node, current, namespace="monitoring", pod_prefix="falco-",
           should_stop=lambda: False, recheck_seconds=RECHECK_SECONDS):
    tail = Tail(node, current[1], replay=True)
    checks = queue.Queue(maxsize=1)
    checking = None
    deadline = time.monotonic() + recheck_seconds
    failures = 0
    cancel_discovery = threading.Event()
    dropped = 0

    def check_current():
        _DISCOVERY_CONTEXT.cancel = cancel_discovery
        try:
            result = (discover(node, namespace, pod_prefix), None)
        except (SourceError, OSError) as exc:
            result = (None, str(exc))
        checks.put_nowait(result)

    try:
        while not should_stop():
            try:
                line = tail.lines.get(timeout=0.2)
            except queue.Empty:
                if tail.proc.poll() is not None and not tail.reader.is_alive():
                    raise SourceError(f"Docker log stream exited with code {tail.proc.returncode}")
            else:
                payload = cri_payload(line)
                if payload is not None:
                    print(payload, flush=True)
                elif len(line.split(" ", 3)) == 4 and line.split(" ", 3)[2] == "P":
                    dropped += 1
                    print(f"falco_docker_source: dropped {dropped} CRI partial record(s)",
                          file=sys.stderr, flush=True)
            try:
                selected, error = checks.get_nowait()
            except queue.Empty:
                pass
            else:
                checking = None
                if error is not None:
                    failures += 1
                    delay = min(recheck_seconds * (2 ** min(failures, 4)), 300)
                    print("falco_docker_source: DEGRADED discovery unavailable; "
                          "keeping selected log, current attempt unverified; "
                          f"retry in {delay:g}s: {error}", file=sys.stderr, flush=True)
                else:
                    if selected != current:
                        replacement = Tail(node, selected[1], replay=True)
                        tail.close()
                        tail = replacement
                        current = selected
                        print("falco_docker_source: switched to current Falco log " + current[1],
                              file=sys.stderr, flush=True)
                    if failures:
                        print("falco_docker_source: discovery recovered "
                              "(event flow still requires real-event verification)",
                              file=sys.stderr, flush=True)
                    failures = 0
                    delay = recheck_seconds
                deadline = time.monotonic() + delay
            if checking is None and time.monotonic() >= deadline:
                checking = threading.Thread(target=check_current, daemon=True)
                checking.start()
    finally:
        cancel_discovery.set()
        tail.close()
        if checking is not None:
            checking.join(timeout=3)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--node", required=True)
    parser.add_argument("--namespace", default="monitoring")
    parser.add_argument("--pod-prefix", default="falco-")
    args = parser.parse_args(argv)
    stopped = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stopped.set())
    try:
        current = discover(args.node, args.namespace, args.pod_prefix)
        # Fail once for missing node utilities instead of reconnecting forever.
        docker_read(args.node, "stdbuf", "--version")
        docker_read(args.node, "tail", "--version")
    except (SourceError, OSError) as exc:
        print(f"falco_docker_source: startup preflight failed (stopping): {exc}", file=sys.stderr, flush=True)
        return CONFIG_ERROR
    print("falco_docker_source: selected " + current[1] +
          " (selection only, event flow not yet verified)", file=sys.stderr, flush=True)
    try:
        return stream(args.node, current, args.namespace, args.pod_prefix,
                      should_stop=stopped.is_set)
    except (SourceError, OSError) as exc:
        print(f"falco_docker_source: stream error: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
