import json
from pathlib import Path
from monitoring.detector import run as detector_run
from monitoring.tracee_adapter import classify_tracee_event, parse_tracee_event

def _tracee_exec(binary="/bin/sh", argv=None, ts="2026-12-06T10:00:00Z", pod_uid="pod-uid-1", container_id="containerd://abc123"):
    argv = argv or ["/bin/sh", "-c", "id"]
    return {
        "timestamp": ts,
        "eventName": "sched_process_exec",
        "userId": 100,
        "processName": binary.rsplit('/',1)[-1],
        "matchedPolicies": ["scs-phase2-validation"],
        "container": {"id": container_id, "name": "sandbox-app", "imageName": "docker.io/library/secure-container-sandbox:phase2-sandbox-rc4", "imageDigest": "sha256:deadbeef"},
        "kubernetes": {"podName": "secure-container-sandbox-abc-123", "podNamespace": "secure-container-sandbox", "podUID": pod_uid},
        "args": [{"name": "pathname", "value": binary}, {"name": "argv", "value": argv}],
    }

SANITIZED_SHELL = _tracee_exec()


def test_parse_and_classify_shell():
    e = parse_tracee_event(json.dumps(SANITIZED_SHELL))
    assert e is not None
    a = classify_tracee_event(e, reject_stale=False)
    assert a and a["rule"] == "Sandbox Shell Spawned"
    assert a["sensor"] == "tracee"
    assert a["pod_uid"] == "pod-uid-1"
    assert a["container_id"] == "containerd://abc123"
    assert a["namespace"] == "secure-container-sandbox"


def test_all_eight_rules():
    cases = [
        (_tracee_exec("/bin/sh", ["/bin/sh","-c","id"]), "Sandbox Shell Spawned"),
        ({"timestamp":"2026-12-06T10:00:00Z","eventName":"security_file_open","matchedPolicies":["scs-phase2-validation"],"container":{"id":"containerd://abc123","name":"sandbox-app","imageName":"secure-container-sandbox"},"kubernetes":{"podName":"secure-container-sandbox-abc-123","podNamespace":"secure-container-sandbox","podUID":"pod-uid-1"},"args":[{"name":"pathname","value":"/etc/shadow"}]}, "Sandbox Sensitive File Access"),
        (_tracee_exec("/usr/bin/apt-get", ["/usr/bin/apt-get","update"]), "Sandbox Package Manager Execution"),
        (_tracee_exec("/usr/bin/curl", ["/usr/bin/curl","http://x"]), "Sandbox Unexpected Binary Execution"),
        ({"timestamp":"2026-12-06T10:00:00Z","eventName":"security_socket_connect","matchedPolicies":["scs-phase2-validation"],"container":{"id":"containerd://abc123","name":"sandbox-app","imageName":"secure-container-sandbox"},"kubernetes":{"podName":"secure-container-sandbox-abc-123","podNamespace":"secure-container-sandbox","podUID":"pod-uid-1"},"args":[{"name":"remote_addr","value":{"sin_addr":"1.2.3.4","sin_port":80}}]}, "Sandbox Network Connection Attempt"),
        (_tracee_exec("/usr/bin/sudo", ["/usr/bin/sudo","id"]), "Sandbox Privilege Escalation Attempt"),
        (_tracee_exec("/tmp/evil", ["/tmp/evil"]), "Sandbox Binary from Writable Path"),
        (_tracee_exec("/usr/bin/python3", ["/usr/bin/python3","-c","echo aGVsbG8= | base64 -d"]), "Sandbox Encoded Command Execution"),
    ]
    for ev, rule in cases:
        a = classify_tracee_event(ev, reject_stale=False)
        assert a is not None and a["rule"] == rule, (rule, a)


def test_rejects_stale_missing_identity_wrong_scope():
    assert classify_tracee_event(_tracee_exec(ts="2020-01-01T00:00:00Z"), reject_stale=True) is None
    bad = _tracee_exec(); bad["kubernetes"]["podUID"] = ""
    assert classify_tracee_event(bad, reject_stale=False) is None
    bad2 = _tracee_exec(); bad2["kubernetes"]["podNamespace"] = "default"
    assert classify_tracee_event(bad2, reject_stale=False) is None


def test_detector_routes_tracee(tmp_path: Path):
    log = tmp_path / "a.jsonl"
    code, alerts = detector_run([json.dumps(SANITIZED_SHELL)], log_path=log, dedupe=True, reject_stale=False)
    assert code == 1 and len(alerts) == 1 and alerts[0]["sensor"] == "tracee"


def test_shell_not_downgraded_by_encoded():
    ev = _tracee_exec('/bin/sh', ['/bin/sh','-c','echo aGVsbG8= | base64 -d'])
    a = classify_tracee_event(ev, reject_stale=False)
    assert a['rule'] == 'Sandbox Shell Spawned'
    assert a['severity'] == 'CRITICAL'
    assert a.get('secondary_rules') == ['Sandbox Encoded Command Execution']


def _tracee_base(event_name, ts="2026-12-06T10:00:00Z", args=None, **extra):
    ev = {
        "timestamp": ts,
        "eventName": event_name,
        "userId": 100,
        "processName": "cat",
        "matchedPolicies": ["scs-phase2-validation"],
        "container": {"id": "containerd://abc123", "name": "sandbox-app", "imageName": "docker.io/library/secure-container-sandbox:phase2-sandbox-rc4", "imageDigest": "sha256:deadbeef"},
        "kubernetes": {"podName": "secure-container-sandbox-abc-123", "podNamespace": "secure-container-sandbox", "podUID": "pod-uid-1"},
        "args": args or [],
    }
    ev.update(extra)
    return ev


def test_openat_sensitive_file_denied_vs_success():
    denied = _tracee_base("openat", args=[{"name":"pathname","value":"/etc/shadow"},{"name":"flags","value":"O_RDONLY"}])
    denied["returnValue"] = -13
    a = classify_tracee_event(denied, reject_stale=False)
    assert a and a["rule"] == "Sandbox Sensitive File Access"
    assert a["operation_result"] == "denied"
    assert a["target_path"] == "/etc/shadow"

    success = _tracee_base("openat2", args=[{"name":"pathname","value":"/root/.ssh/id_rsa"}])
    success["returnValue"] = 3
    b = classify_tracee_event(success, reject_stale=False)
    assert b and b["rule"] == "Sandbox Sensitive File Access"
    assert b["operation_result"] == "success"
    assert b["eventName"] == "openat2"


def test_sensitive_path_boundary_matching():
    bad = _tracee_base("security_file_open", args=[{"name":"pathname","value":"/etc/shadow2"}])
    assert classify_tracee_event(bad, reject_stale=False) is None
    ok = _tracee_base("security_file_open", args=[{"name":"pathname","value":"/root/.ssh/known_hosts"}])
    assert classify_tracee_event(ok, reject_stale=False)["rule"] == "Sandbox Sensitive File Access"


def test_net_tcp_connect_dst_port_attempt_and_validation():
    ev = _tracee_base("net_tcp_connect", args=[{"name":"dst","value":"203.0.113.10"},{"name":"dst_port","value":443}])
    a = classify_tracee_event(ev, reject_stale=False)
    assert a and a["rule"] == "Sandbox Network Connection Attempt"
    assert a["operation_result"] == "attempt_observed"
    assert a["dest_addr"] == "203.0.113.10"
    assert a["dest_port"] == 443

    # ipv6
    ev6 = _tracee_base("net_tcp_connect", args=[{"name":"dst","value":"2001:db8::10"},{"name":"dst_port","value":8443}])
    a6 = classify_tracee_event(ev6, reject_stale=False)
    assert a6 and a6["dest_addr"] == "2001:db8::10"

    # malformed/missing should not alert
    bads = [
        _tracee_base("net_tcp_connect", args=[{"name":"dst","value":""},{"name":"dst_port","value":443}]),
        _tracee_base("net_tcp_connect", args=[{"name":"dst","value":"not-an-ip"},{"name":"dst_port","value":443}]),
        _tracee_base("net_tcp_connect", args=[{"name":"dst","value":"127.0.0.1"},{"name":"dst_port","value":443}]),
        _tracee_base("net_tcp_connect", args=[{"name":"dst_port","value":443}]),
    ]
    for bad in bads:
        assert classify_tracee_event(bad, reject_stale=False) is None

    denied = _tracee_base("net_tcp_connect", args=[{"name":"dst","value":"198.51.100.2"},{"name":"dst_port","value":443}])
    denied["returnValue"] = -111
    ad = classify_tracee_event(denied, reject_stale=False)
    assert ad and ad["operation_result"] == "attempt_denied"


def test_setuid_setgid_setresuid_root_target_only_and_result():
    denied = _tracee_base("setuid", args=[{"name":"uid","value":0}])
    denied["returnValue"] = -1
    a = classify_tracee_event(denied, reject_stale=False)
    assert a and a["rule"] == "Sandbox Privilege Escalation Attempt"
    assert a["operation_result"] == "denied"
    assert a["target_uid"] == 0

    ok = _tracee_base("setresuid", args=[{"name":"ruid","value":1000},{"name":"euid","value":0},{"name":"suid","value":0}])
    ok["returnValue"] = 0
    b = classify_tracee_event(ok, reject_stale=False)
    assert b and b["operation_result"] == "success"

    # non-root target should not alert (routine/noise/benign)
    benign = _tracee_base("setgid", args=[{"name":"gid","value":1000}])
    benign["returnValue"] = 0
    assert classify_tracee_event(benign, reject_stale=False) is None

    # missing root target -> no alert
    missing = _tracee_base("setuid", args=[{"name":"uid","value":1000}])
    assert classify_tracee_event(missing, reject_stale=False) is None

    # routine init / no-op: already-root caller succeeding to root should NOT alert
    init = _tracee_base("setuid", args=[{"name":"uid","value":0}])
    init["userId"] = 0
    init["returnValue"] = 0
    assert classify_tracee_event(init, reject_stale=False) is None

    # unknown caller with success is fail-safe (no escalation proof)
    unknown = _tracee_base("setresuid", args=[{"name":"ruid","value":0},{"name":"euid","value":0},{"name":"suid","value":0}])
    unknown.pop("userId", None)
    unknown["returnValue"] = 0
    assert classify_tracee_event(unknown, reject_stale=False) is None

    # denied attempt from root caller is still suspicious/blocked attempt
    denied_root = _tracee_base("setgid", args=[{"name":"gid","value":0}])
    denied_root["userId"] = 0
    denied_root["returnValue"] = -1
    d = classify_tracee_event(denied_root, reject_stale=False)
    assert d and d["operation_result"] == "denied"


def test_commit_creds_requires_explicit_privilege_transition():
    priv = _tracee_base("commit_creds", args=[{"name":"old_cred","value":{"uid":1000,"euid":1000}}, {"name":"new_cred","value":{"uid":0,"euid":0}}])
    a = classify_tracee_event(priv, reject_stale=False)
    assert a and a["rule"] == "Sandbox Privilege Escalation Attempt"
    assert a["operation_result"] == "observed"
    assert a["old_euid"] == 1000
    assert a["new_euid"] == 0

    # no evidence / same non-root / root->root should not alert
    nope = _tracee_base("commit_creds", args=[{"name":"old_cred","value":{"uid":0,"euid":0}}, {"name":"new_cred","value":{"uid":0,"euid":0}}])
    assert classify_tracee_event(nope, reject_stale=False) is None
    missing = _tracee_base("commit_creds", args=[{"name":"new_cred","value":{"uid":0,"euid":0}}])
    assert classify_tracee_event(missing, reject_stale=False) is None
    lateral = _tracee_base("commit_creds", args=[{"name":"old_cred","value":{"uid":1000,"euid":1000}}, {"name":"new_cred","value":{"uid":1001,"euid":1001}}])
    assert classify_tracee_event(lateral, reject_stale=False) is None


def test_security_bprm_check_not_unconditionally_classified():
    ev = _tracee_base("security_bprm_check", args=[{"name":"pathname","value":"/bin/sh"}])
    assert classify_tracee_event(ev, reject_stale=False) is None


def test_sensitive_args_redacted_in_process_arguments_and_output():
    ev = _tracee_exec("/usr/bin/curl", ["/usr/bin/curl", "-H", "Authorization: Bearer secret", "https://example.invalid"])
    # also include token-like arg to ensure redaction
    ev["args"] = [{"name":"pathname","value":"/usr/bin/curl"}, {"name":"argv","value":["/usr/bin/curl","--password=hunter2","https://example.invalid"]}]
    a = classify_tracee_event(ev, reject_stale=False)
    assert a and a["rule"] == "Sandbox Unexpected Binary Execution"
    assert "hunter2" not in (a.get("process_arguments") or "")
    assert "[REDACTED]" in (a.get("process_arguments") or "")
    assert "hunter2" not in (a.get("output") or "")

    # ensure redaction applies when cmdline carries secret
    ev2 = _tracee_exec("/usr/bin/wget", ["/usr/bin/wget","--header=Cookie: session=abc123","http://x"])
    a2 = classify_tracee_event(ev2, reject_stale=False)
    assert "abc123" not in (a2.get("process_arguments") or "")
    assert "abc123" not in (a2.get("output") or "")


def test_missing_or_unauthorized_policy_identity_rejected():
    ev = _tracee_exec()
    ev["matchedPolicies"] = []
    assert classify_tracee_event(ev, reject_stale=False) is None
    ev2 = _tracee_exec()
    ev2["matchedPolicies"] = ["other-policy"]
    assert classify_tracee_event(ev2, reject_stale=False) is None


def test_busybox_shell_applet_classified_as_shell_critical():
    # Actual observed schema: pathname=/bin/busybox, processName=sh
    ev = _tracee_base("sched_process_exec", args=[
        {"name": "pathname", "value": "/bin/busybox"},
        {"name": "argv", "value": ["sh"]},
    ])
    ev["processName"] = "sh"
    a = classify_tracee_event(ev, reject_stale=False)
    assert a is not None
    assert a["rule"] == "Sandbox Shell Spawned"
    assert a["severity"] == "CRITICAL"
    assert a.get("busybox_applet") == "sh"

    # busybox ash variant
    ev2 = _tracee_base("sched_process_exec", args=[
        {"name": "pathname", "value": "/bin/busybox"},
        {"name": "argv", "value": ["ash", "-c", "id"]},
    ])
    ev2["processName"] = "ash"
    a2 = classify_tracee_event(ev2, reject_stale=False)
    assert a2 and a2["rule"] == "Sandbox Shell Spawned"


def test_busybox_non_shell_utility_not_classified_as_shell():
    ev = _tracee_base("sched_process_exec", args=[
        {"name": "pathname", "value": "/bin/busybox"},
        {"name": "argv", "value": ["ls", "-la", "/"]},
    ])
    ev["processName"] = "ls"
    assert classify_tracee_event(ev, reject_stale=False) is None

    ev2 = _tracee_base("sched_process_exec", args=[
        {"name": "pathname", "value": "/bin/busybox"},
        {"name": "argv", "value": ["cat", "/etc/hostname"]},
    ])
    ev2["processName"] = "cat"
    assert classify_tracee_event(ev2, reject_stale=False) is None

    # busybox wget applet should still be classified as unexpected binary (not shell)
    ev3 = _tracee_base("sched_process_exec", args=[
        {"name": "pathname", "value": "/bin/busybox"},
        {"name": "argv", "value": ["wget", "http://example.invalid"]},
    ])
    ev3["processName"] = "wget"
    a3 = classify_tracee_event(ev3, reject_stale=False)
    assert a3 and a3["rule"] == "Sandbox Unexpected Binary Execution"
    assert a3["severity"] == "WARNING"
