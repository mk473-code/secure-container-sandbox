"""Bounded, reversible Falco metrics diagnostic. No rules/priority changes.

Requires the pre-existing two-ConfigMap JSON backup. `run` enables only
Prometheus kernel/rule metrics, observes for <=180 seconds, then restores
exact original falco.yaml even on Ctrl+C/error. `restore` recovers after a
hard interruption, using the durable journal beside the backup. It refuses
to overwrite concurrent edits. No workload mutation or generated alerts.
"""
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys
import time
import yaml

BASE = ["docker", "exec", "-i", "scs-control-plane", "kubectl",
        "--kubeconfig=/etc/kubernetes/admin.conf", "--request-timeout=10s"]
NAMESPACE = "monitoring"
KEY = "falco.yaml"


def query(*args, payload=None):
    result = subprocess.run(BASE + list(args), input=payload,
                            capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise RuntimeError(result.stderr.strip()[-3000:] or "kubectl failed")
    return result.stdout


def get_config():
    return json.loads(query("get", "configmap", "falco", "-n", NAMESPACE, "-o", "json"))


def load_backup(path):
    raw = path.read_bytes()
    obj = json.loads(raw)
    items = obj.get("items", [])
    by_name = {item["metadata"]["name"]: item for item in items}
    if set(by_name) != {"falco", "falco-rules"} or len(items) != 2:
        raise ValueError("backup must contain exactly falco and falco-rules ConfigMaps")
    for name, item in by_name.items():
        if item.get("kind") != "ConfigMap" or item["metadata"].get("namespace") != NAMESPACE:
            raise ValueError("unexpected backup kind or namespace")
        if not isinstance(item.get("data"), dict):
            raise ValueError("backup ConfigMap has no data")
    original = by_name["falco"]["data"][KEY]
    if not isinstance(yaml.safe_load(original), dict):
        raise ValueError("backup falco.yaml must be a mapping")
    return original, hashlib.sha256(raw).hexdigest()


def instrument(original):
    config = yaml.safe_load(original)
    if config.get("watch_config_files", True) is not False:
        raise ValueError("signal diagnostic requires explicit watch_config_files: false")
    web = config.setdefault("webserver", {})
    if web.get("enabled") is not True or web.get("listen_port", 8765) != 8765:
        raise ValueError("expected enabled port8765 webserver")
    metrics = config.setdefault("metrics", {})
    metrics.update(enabled=True, interval="5s", output_rule=False,
                   output_file="", kernel_event_counters_enabled=True,
                   rules_counters_enabled=True, resource_utilization_enabled=False,
                   state_counters_enabled=False, libbpf_stats_enabled=False,
                   plugins_metrics_enabled=False,
                   kernel_event_counters_per_cpu_enabled=False)
    web["prometheus_metrics_enabled"] = True
    # Only metrics and the Prometheus endpoint may differ semantically.
    baseline = yaml.safe_load(original)
    for key in set(config) | set(baseline):
        if key not in ("metrics", "webserver") and config.get(key) != baseline.get(key):
            raise ValueError("unexpected non-metrics change")
    return yaml.safe_dump(config, sort_keys=False)


def node_read(node, *args):
    if not re.fullmatch(r"scs-(worker|control-plane)", node):
        raise RuntimeError("unexpected node")
    result = subprocess.run(["docker", "exec", node, *args], capture_output=True,
                            text=True, timeout=20)
    if result.returncode:
        raise RuntimeError(result.stderr[-1500:] or "node command failed")
    return result.stdout


def identities():
    pods = json.loads(query("get", "pods", "-n", NAMESPACE,
        "-l", "app.kubernetes.io/name=falco", "-o", "json"))["items"]
    result = {}
    for pod in pods:
        name = pod["metadata"]["name"]
        if pod["metadata"].get("deletionTimestamp"):
            raise RuntimeError("Falco pod terminating")
        node = pod["spec"]["nodeName"]
        statuses = [c for c in pod["status"]["containerStatuses"] if c["name"] == "falco"]
        if len(statuses) != 1 or "running" not in statuses[0]["state"]:
            raise RuntimeError("Falco container not running")
        cid = statuses[0]["containerID"].removeprefix("containerd://")
        if not re.fullmatch(r"[a-f0-9]{64}", cid):
            raise RuntimeError("invalid container identity")
        inspect = json.loads(node_read(node, "crictl", "inspect", cid))
        pid = int(inspect["info"]["pid"])
        if pid <= 1:
            raise RuntimeError("invalid Falco host PID")
        cmd = node_read(node, "cat", f"/proc/{pid}/cmdline")
        if cmd.rstrip("\0") != "/usr/bin/falco":
            raise RuntimeError("Falco argv changed or PID is not Falco")
        stat = node_read(node, "cat", f"/proc/{pid}/stat")
        start = stat.rsplit(")", 1)[1].split()[19]
        status = node_read(node, "cat", f"/proc/{pid}/status")
        caught = next(line.split()[1] for line in status.splitlines() if line.startswith("SigCgt:"))
        if not int(caught, 16) & 1:
            raise RuntimeError("SIGHUP handler not installed")
        result[name] = {"node": node, "cid": cid, "pid": pid, "start": start}
    if sum(i["node"] == "scs-worker" for i in result.values()) != 1:
        raise RuntimeError("expected exactly one worker Falco")
    return result


def verify_mounts(expected, targets, timeout=150):
    deadline = time.monotonic() + timeout
    last = "projection pending"
    while time.monotonic() < deadline:
        try:
            if identities() != targets:
                raise RuntimeError("Falco identity changed; refusing signal")
            if all(node_read(i["node"], "cat", f"/proc/{i['pid']}/root/etc/falco/falco.yaml") == expected
                   for i in targets.values()):
                return
        except Exception as exc:
            last = str(exc)
        time.sleep(5)
    raise RuntimeError("mounted config not verified: " + last)


def signal_worker(targets):
    if identities() != targets:
        raise RuntimeError("Falco identity changed; refusing signal")
    worker = next(i for i in targets.values() if i["node"] == "scs-worker")
    # Recheck starttime, exact argv and caught-HUP bit in the same node command
    # that signals. Values are validated numeric identities, never shell prose.
    script = r'''set -eu
pid="$1"; start="$2"
test "$(awk '{print $22}' /proc/$pid/stat)" = "$start"
test "$(tr '\000' ' ' < /proc/$pid/cmdline)" = '/usr/bin/falco '
mask=$(awk '/^SigCgt:/ {print $2}' /proc/$pid/status)
test "$((0x$mask & 1))" = 1
kill -HUP "$pid"
'''
    node_read(worker["node"], "sh", "-c", script, "falco-metrics", str(worker["pid"]), worker["start"])


def activate(expected, targets, before):
    verify_mounts(expected, targets)
    signal_worker(targets)
    wait_reload(before, worker_only=True)


def replace_config(before, after):
    current = get_config()
    if current["data"].get(KEY) != before:
        raise RuntimeError("falco.yaml changed concurrently; refusing overwrite")
    patch = [{"op": "test", "path": "/metadata/resourceVersion",
              "value": current["metadata"]["resourceVersion"]},
             {"op": "test", "path": "/data/falco.yaml", "value": before},
             {"op": "replace", "path": "/data/falco.yaml", "value": after}]
    query("patch", "configmap", "falco", "-n", NAMESPACE, "--type=json",
          "--patch-file=/dev/stdin", payload=json.dumps(patch))
    if get_config()["data"].get(KEY) != after:
        raise RuntimeError("ConfigMap readback mismatch")


def pod_status():
    obj = json.loads(query("get", "pods", "-n", NAMESPACE,
                           "-l", "app.kubernetes.io/name=falco", "-o", "json"))
    pods = {}
    for pod in obj.get("items", []):
        if pod.get("metadata", {}).get("deletionTimestamp"):
            continue
        if not any(c.get("name") == "falco" for c in pod["spec"]["containers"]):
            continue
        name = pod["metadata"]["name"]
        pods[name] = json.loads(query("get", "--raw",
             f"/api/v1/namespaces/{NAMESPACE}/pods/{name}:8765/proxy/reload"))
    if not pods:
        raise RuntimeError("no Falco pod readiness responses")
    return pods


def wait_reload(before, timeout=110, worker_only=False):
    deadline = time.monotonic() + timeout
    last = "no readiness response"
    while time.monotonic() < deadline:
        try:
            now = pod_status()
            if set(now) != set(before):
                raise RuntimeError("Falco pod set changed during diagnostic")
            if worker_only:
                target_names = {n for n, i in identities().items() if i["node"] == "scs-worker"}
                for n in set(before) - target_names:
                    if now[n] != before[n]:
                        raise RuntimeError("non-worker Falco reload state changed unexpectedly")
            else:
                target_names = set(before)
            applied = all(s.get("ready") is True and (
                s.get("instance_id") != before[n].get("instance_id") or
                s.get("applied_generation", 0) > before[n].get("applied_generation", 0))
                for n, s in now.items() if n in target_names)
            if applied:
                return now
            last = json.dumps(now)
        except Exception as exc:
            last = str(exc)
        time.sleep(5)
    raise RuntimeError("reload unverified before timeout: " + last)


def save_journal(path, value):
    import os
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(value, fh, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def restore(journal_path):
    journal = json.loads(journal_path.read_text(encoding="utf-8"))
    original, digest = load_backup(Path(journal["backup"]))
    if digest != journal["backup_sha256"] or original != journal["original"]:
        raise RuntimeError("original backup changed; refusing restore")
    current = get_config()["data"].get(KEY)
    if current == original:
        print("Original ConfigMap data already present. Reload still needs verification.", flush=True)
        if journal.get("restored"):
            return
        before = journal.get("restore_before", journal["before_apply"])
    elif current == journal["instrumented"]:
        try:
            before = pod_status()
        except Exception:
            # Broken instrumentation/readiness must never block the restore write.
            before = copy.deepcopy(journal["before_apply"])
            for name, state in before.items():
                if journal["targets"][name]["node"] == "scs-worker":
                    state["applied_generation"] = state.get("applied_generation", 0) + 1
        journal["restore_before"] = before
        save_journal(journal_path, journal)
        replace_config(current, original)
    else:
        raise RuntimeError("concurrent falco.yaml edit; refusing to overwrite it")
    activate(original, journal["targets"], before)
    journal["restored"] = True
    save_journal(journal_path, journal)
    print("RESTORED: exact original falco.yaml read back and Falco reload readiness verified.", flush=True)


def run(backup, seconds=120, exec_test=False):
    if not 10 <= seconds <= 180:
        raise ValueError("observation must be 10..180 seconds")
    original, digest = load_backup(backup)
    changed = instrument(original)
    if get_config()["data"].get(KEY) != original:
        raise RuntimeError("live config differs from original backup; refusing mutation")
    targets = identities()
    verify_mounts(original, targets)
    before = pod_status()
    if not all(v.get("ready") is True for v in before.values()):
        raise RuntimeError("Falco not ready before diagnostic")
    journal_path = backup.with_name("metrics-diagnostic-journal.json")
    journal = {"backup": str(backup.resolve()), "backup_sha256": digest,
               "original": original, "instrumented": changed, "before_apply": before, "targets": targets}
    # x mode: never replace an earlier recovery journal or the original backup.
    with journal_path.open("x", encoding="utf-8") as fh:
        json.dump(journal, fh, indent=2)
        fh.flush()
        import os
        os.fsync(fh.fileno())
    try:
        replace_config(original, changed)
        activate(changed, targets, before)
        print("METRICS ACTIVE. Rules/priority unchanged.", flush=True)
        deadline = time.monotonic() + seconds
        event_sent = False
        snapshot_count = 0
        while time.monotonic() < deadline:
            pods = json.loads(query("get", "pods", "-n", NAMESPACE,
                             "-l", "app.kubernetes.io/name=falco", "-o", "json"))
            for pod in pods["items"]:
                if pod["spec"].get("nodeName") != "scs-worker":
                    continue
                name = pod["metadata"]["name"]
                raw = query("get", "--raw",
                    f"/api/v1/namespaces/{NAMESPACE}/pods/{name}:8765/proxy/metrics")
                print("METRICS SNAPSHOT " + time.strftime("%H:%M:%S"), flush=True)
                lines = [line for line in raw.splitlines() if not line.startswith("#")
                         and any(term in line.lower() for term in
                                 ("n_evts", "n_drops", "rule", "num_evts", "events_total"))]
                print("\n".join(lines[:60]) or "No matching counter names; metrics response retained locally.", flush=True)
                journal_path.with_name("latest-metrics.txt").write_text(raw, encoding="utf-8")
                with journal_path.with_name("metrics-snapshots.jsonl").open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"time": time.time(), "pod": name, "metrics": raw}) + "\n")
            snapshot_count += 1
            if exec_test and not event_sent and snapshot_count >= 1:
                print("CONTROLLED REAL TEST: executing sh -c id in the sandbox workload.", flush=True)
                result = query("exec", "-n", "secure-container-sandbox",
                               "deploy/secure-container-sandbox", "--", "sh", "-c", "id")
                print("TEST EXEC OUTPUT: " + result.strip(), flush=True)
                event_sent = True
            time.sleep(10)
    finally:
        try:
            restore(journal_path)
        except BaseException as exc:
            print("RESTORE NOT VERIFIED: " + str(exc) +
                  "\nRun this helper's restore mode with the same backup path.",
                  file=sys.stderr, flush=True)
            raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "run", "restore"))
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--exec-test", action="store_true",
                        help="After the first metrics snapshot, execute the authorized "
                             "harmless sh -c id test in the sandbox workload.")
    args = parser.parse_args(argv)
    try:
        if args.mode == "check":
            original, digest = load_backup(args.backup)
            instrument(original)
            if get_config()["data"].get(KEY) != original:
                raise RuntimeError("live config differs from original backup")
            targets = identities()
            verify_mounts(original, targets)
            print("Read-only verified identities and mounted originals:", targets)
            print("Valid two-ConfigMap backup; SHA256 " + digest)
        elif args.mode == "restore":
            restore(args.backup.with_name("metrics-diagnostic-journal.json"))
        else:
            run(args.backup, args.seconds, args.exec_test)
    except (Exception, KeyboardInterrupt) as exc:
        print("Diagnostic stopped: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
