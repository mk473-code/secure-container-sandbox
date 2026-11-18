"""Stream Falco JSON events from a Kind node over `docker exec`.

The Kubernetes API host path (port-forwarded through Docker Desktop) has
proven unstable for long-lived streams on some Windows hosts. This source
reads the Falco container's CRI log files directly on the node filesystem
via `docker exec <node> tail -F`, strips the CRI log prefix in Python
(no shell pipelines, no quoting for the user to audit), and emits pure
JSON lines on stdout - exactly what the collector's detector parses.

Used by the collector as:
    --source-cmd "python -m monitoring.falco_docker_source --node scs-worker"

Design notes:
- No Kubernetes API involved: the stream rides Docker's own transport.
- tail -n 0 starts at the end of the current log (no replay of old
  events); -F follows across log rotation by name.
- stdbuf -oL keeps tail's stdout line-buffered through the pipe.
- CRI "P" (partial) records are dropped and counted on stderr; Falco
  JSON lines are far below the CRI partial threshold, so a dropped
  partial indicates something unusual and is reported, not hidden.
- When docker exec dies, this process exits nonzero with the exit code
  on stderr, which the collector's reconnect loop surfaces verbatim.
"""

import argparse
import re
import subprocess
import sys

CRI_PREFIX_FIELDS = 3  # timestamp, stream (stdout|stderr), flag (F|P)

# Pod log directories are <namespace>_<pod-name>_<32-hex pod uid>. Matching
# the uid suffix keeps look-alike names (e.g. a "falco-rules" configmap
# directory, which has no logs) out of the source.


def _pod_dir_re(namespace: str, pod_prefix: str) -> re.Pattern:
    return re.compile(r"^{}{}[a-z0-9]+_[0-9a-f]{{32}}$".format(
        re.escape(namespace + "_"), re.escape(pod_prefix)))


def list_falco_logs(node: str, namespace: str = "monitoring",
                    pod_prefix: str = "falco-") -> list[str]:
    """Return sorted CRI log paths for the Falco pods on the node."""
    out = subprocess.run(
        ["docker", "exec", node, "ls", "/var/log/pods"],
        capture_output=True, text=True, check=True).stdout
    match = _pod_dir_re(namespace, pod_prefix).match
    return sorted(
        "/var/log/pods/{}/falco/0.log".format(line.strip())
        for line in out.splitlines()
        if match(line.strip()))


def cri_payload(line: str) -> str | None:
    """Extract the JSON payload from a CRI log line, or None to skip.

    CRI format: ``<timestamp> <stdout|stderr> <F|P> <content>``.
    Partial ("P") records, malformed lines and non-JSON content
    (e.g. ``==> path <==`` headers from tail) return None.
    """
    parts = line.rstrip("\n").split(" ", CRI_PREFIX_FIELDS)
    if len(parts) <= CRI_PREFIX_FIELDS:
        return None
    if parts[2] != "F":
        return None
    payload = parts[CRI_PREFIX_FIELDS].strip()
    return payload if payload.startswith("{") else None


def stream(node: str, paths: list[str]) -> int:
    """Follow the logs, printing JSON payloads; return the exit code."""
    cmd = ["docker", "exec", node, "stdbuf", "-oL",
           "tail", "-n", "0", "-F"] + paths
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    dropped_partials = 0
    assert proc.stdout is not None
    for line in proc.stdout:
        payload = cri_payload(line)
        if payload is None:
            parts = line.split(" ", CRI_PREFIX_FIELDS)
            if len(parts) > CRI_PREFIX_FIELDS and parts[2] == "P":
                dropped_partials += 1
                print("falco_docker_source: dropped {} CRI partial "
                      "record(s)".format(dropped_partials),
                      file=sys.stderr, flush=True)
            continue
        print(payload, flush=True)
    return proc.wait()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--node", required=True,
                        help="Kind node container (e.g. scs-worker)")
    parser.add_argument("--namespace", default="monitoring")
    parser.add_argument("--pod-prefix", default="falco-")
    args = parser.parse_args(argv)
    paths = list_falco_logs(args.node, args.namespace, args.pod_prefix)
    if not paths:
        print("falco_docker_source: no Falco logs found on node "
              "{}".format(args.node), file=sys.stderr)
        return 1
    code = stream(args.node, paths)
    if code:
        print("falco_docker_source: docker exec stream exited with "
              "code {}".format(code), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
