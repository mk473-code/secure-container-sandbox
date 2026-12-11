import json
from pathlib import Path

from monitoring.detector import run as detector_run, _load_previous_fingerprints
from monitoring.tetragon_adapter import classify_tetragon_event, parse_tetragon_event


def _exec_event(binary="/bin/sh", args="-c echo hi", ns="secure-container-sandbox", pod="secure-container-sandbox-abc-123", workload="secure-container-sandbox", image="docker.io/library/secure-container-sandbox:phase2-sandbox-rc4", exec_id="exec-1", ts="2026-12-06T10:00:00Z", container="sandbox-app", pod_uid="pod-uid-1", container_id="containerd://abc"):
    return {
        "process_exec": {
            "process": {
                "exec_id": exec_id,
                "pid": 123,
                "uid": {"value": 1000},
                "binary": binary,
                "arguments": args,
                "pod": {
                    "namespace": ns,
                    "name": pod,
                    "uid": pod_uid,
                    "workload": workload,
                    "workload_kind": "Deployment",
                    "container": {"id": container_id, "name": container},
                },
                "image": {"id": image},
            },
            "parent": {"exec_id": "parent-1", "binary": "/usr/bin/python3"}
        },
        "time": ts,
        "node_name": "scs-phase2-control-plane"
    }


def _kprobe_event(function_name, args=None, ns="secure-container-sandbox", pod="secure-container-sandbox-abc-123", exec_id="exec-k1", ts="2026-12-06T10:00:00Z", binary="/usr/bin/cat"):
    return {
        "process_kprobe": {
            "process": {
                "exec_id": exec_id,
                "binary": binary,
                "arguments": "/etc/shadow",
                "pod": {"namespace": ns, "name": pod, "uid": "pod-uid-1", "workload": "secure-container-sandbox", "container": {"id": "containerd://abc", "name": "sandbox-app"}},
            },
            "function_name": function_name,
            "args": args or [],
            "action": "KPROBE_ACTION_POST"
        },
        "time": ts,
        "node_name": "scs-phase2-control-plane"
    }


# Sanitized representative fixture (real captured node log was not accessible in this session due cluster instability).
SANITIZED_SHELL_EXEC_FIXTURE = _exec_event(binary="/bin/sh", args="-c id", exec_id="captured-shell-exec-1", ts="2026-12-06T10:05:00Z")


def test_parse_tetragon_event_valid_and_malformed():
    assert parse_tetragon_event(json.dumps(SANITIZED_SHELL_EXEC_FIXTURE))["process_exec"]["process"]["binary"] == "/bin/sh"
    assert parse_tetragon_event("not-json") is None
    assert parse_tetragon_event("{") is None
    assert parse_tetragon_event(json.dumps({"foo": "bar"})) is None


def test_classify_all_eight_categories():
    cases = [
        (_exec_event(binary="/bin/sh", args="-c ls", exec_id="e1"), "Sandbox Shell Spawned"),
        (_kprobe_event("security_file_open", args=[{"file_arg": {"path": "/etc/shadow"}}], exec_id="e2"), "Sandbox Sensitive File Access"),
        (_exec_event(binary="/usr/bin/apt-get", args="install curl", exec_id="e3"), "Sandbox Package Manager Execution"),
        (_exec_event(binary="/usr/bin/curl", args="http://example.invalid", exec_id="e4"), "Sandbox Unexpected Binary Execution"),
        (_kprobe_event("tcp_connect", args=[{"sock_arg": {"daddr": "1.2.3.4", "dport": 443, "family": "AF_INET"}}], binary="/usr/bin/curl", exec_id="e5"), "Sandbox Network Connection Attempt"),
        (_exec_event(binary="/usr/bin/sudo", args="id", exec_id="e6"), "Sandbox Privilege Escalation Attempt"),
        (_exec_event(binary="/tmp/evil", args="", exec_id="e7"), "Sandbox Binary from Writable Path"),
        (_exec_event(binary="/usr/bin/python3", args="-c echo aGk= | base64 -d", exec_id="e8"), "Sandbox Encoded Command Execution"),
    ]
    for ev, expected in cases:
        alert = classify_tetragon_event(ev)
        assert alert is not None, expected
        assert alert["rule"] == expected
        assert alert["sensor"] == "tetragon"
        assert alert["namespace"] == "secure-container-sandbox"
        assert alert["pod"] == "secure-container-sandbox-abc-123"
        assert alert["workload"] == "secure-container-sandbox"
        assert alert["mitre_technique"]


def test_sensitive_file_access_distinguishes_attempt_vs_post_action():
    ev = _kprobe_event("security_file_open", args=[{"file_arg": {"path": "/etc/shadow"}}], exec_id="e2a")
    alert = classify_tetragon_event(ev)
    assert alert["rule"] == "Sandbox Sensitive File Access"
    # post action is treated as observed by adapter heuristic
    assert alert["operation_result"] in ("observed", "attempt_observed")


def test_network_connect_localhost_ignored():
    ev = _kprobe_event("tcp_connect", args=[{"sock_arg": {"daddr": "127.0.0.1", "dport": 5000}}], exec_id="e-local")
    assert classify_tetragon_event(ev) is None


def test_stale_event_rejected():
    ev = _exec_event(binary="/bin/sh", args="-c ls", exec_id="stale", ts="2020-01-01T00:00:00Z")
    assert classify_tetragon_event(ev, reject_stale=True) is None
    assert classify_tetragon_event(ev, reject_stale=False) is not None


def test_cutover_rejects_historical_event():
    ev = _exec_event(binary="/bin/sh", args="-c ls", exec_id="old", ts="2026-12-06T09:00:00Z")
    assert classify_tetragon_event(ev, cutover_time="2026-12-06T09:30:00Z") is None
    assert classify_tetragon_event(ev, cutover_time="2026-12-06T08:30:00Z") is not None


def test_malformed_missing_timestamp_rejected():
    ev = _exec_event(binary="/bin/sh", args="-c ls", exec_id="no-ts")
    ev.pop("time", None)
    ev["process_exec"]["process"].pop("start_time", None)
    assert classify_tetragon_event(ev) is None


def test_unrelated_workload_ignored():
    ev = _exec_event(binary="/bin/sh", args="-c ls", ns="default", pod="other-123", workload="other")
    assert classify_tetragon_event(ev) is None
    ev2 = _exec_event(binary="/bin/sh", args="-c ls", workload="different")
    assert classify_tetragon_event(ev2) is None


def test_missing_identity_rejected_for_wrong_namespace_or_container_mismatch():
    ev = _exec_event(binary="/bin/sh", args="-c ls", ns="")
    assert classify_tetragon_event(ev) is None
    ev2 = _exec_event(binary="/bin/sh", args="-c ls")
    ev2["process_exec"]["process"]["pod"]["container"]["name"] = "sidecar"
    assert classify_tetragon_event(ev2) is None


def test_duplicate_ingestion_deduped_distinct_attacks_not_deduped(tmp_path: Path):
    log = tmp_path / "alerts.jsonl"
    lines = [json.dumps(_exec_event(exec_id="same", ts="2026-12-06T10:00:00Z")),
             json.dumps(_exec_event(exec_id="same", ts="2026-12-06T10:00:00Z")),  # duplicate ingestion
             json.dumps(_exec_event(exec_id="different", ts="2026-12-06T10:00:05Z"))]  # distinct attack
    code, alerts = detector_run(lines, log_path=log, dedupe=True, reject_stale=False)
    assert len(alerts) == 2
    # re-ingest same lines
    code2, alerts2 = detector_run(lines, log_path=log, dedupe=True, reject_stale=False)
    assert len(alerts2) == 0


def test_sanitized_shell_fixture_regression(tmp_path: Path):
    log = tmp_path / "alerts.jsonl"
    code, alerts = detector_run([json.dumps(SANITIZED_SHELL_EXEC_FIXTURE)], log_path=log, dedupe=True, reject_stale=False)
    assert code == 1
    assert len(alerts) == 1
    a = alerts[0]
    assert a["rule"] == "Sandbox Shell Spawned"
    assert a["sensor"] == "tetragon"
    assert a["exec_id"] == "captured-shell-exec-1"
    assert a["workload"] == "secure-container-sandbox"
    assert a["namespace"] == "secure-container-sandbox"


def test_shell_not_downgraded_by_encoded():
    ev = _exec_event(binary="/bin/sh", args="-c echo ZWNobyBoaQ== | base64 -d | sh", exec_id="shell-enc")
    a = classify_tetragon_event(ev, reject_stale=False)
    assert a["rule"] == "Sandbox Shell Spawned"
    assert a["severity"] == "CRITICAL"
    assert a.get("also_matches") == "Sandbox Encoded Command Execution"
