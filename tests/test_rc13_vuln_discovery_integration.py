import json
import os
import subprocess
from pathlib import Path

from flask import Flask

from phase2 import api as p2
from phase2.api import _vuln_report_summary, _vuln_summary

ROOT = Path(__file__).resolve().parents[1]


def _load_real_report(name: str) -> dict:
    local = ROOT / "security" / "reports" / name
    if local.exists():
        return json.loads(local.read_text(encoding="utf-8"))
    # Read-only from running container persistent mount (RC12).
    cmd = ["wsl.exe", "-d", "Ubuntu-24.04", "-u", "root", "-e", "docker", "exec", "scs-phase2-management", "cat", f"/app/security/reports/{name}"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    assert p.returncode == 0, p.stderr[:200]
    return json.loads(p.stdout)


def test_real_reports_present_and_parse_without_modification():
    sandbox = _load_real_report("vulnerability-report-sandbox-rc4-current.json")
    mgmt = _load_real_report("vulnerability-report-management-rc12.json")
    # parse through real parser using temp files (no modification to originals)
    import tempfile
    from pathlib import Path as P
    with tempfile.TemporaryDirectory() as td:
        td = P(td)
        sp = td / "vulnerability-report-sandbox-rc4-current.json"
        mp = td / "vulnerability-report-management-rc12.json"
        sp.write_text(json.dumps(sandbox), encoding="utf-8")
        mp.write_text(json.dumps(mgmt), encoding="utf-8")
        s = _vuln_report_summary(sp, sp.name)
        m = _vuln_report_summary(mp, mp.name)
    assert s["available"] is True and m["available"] is True
    assert s["total"] == 7
    assert s["counts"]["MEDIUM"] == 5
    assert s["counts"]["LOW"] == 2
    assert s["image_id"]
    assert m["image_id"] and m["image_id"] != s["image_id"]


def test_dynamic_discovery_rejects_symlink_invalid_and_malformed(tmp_path, monkeypatch):
    reports = tmp_path / "security" / "reports"
    reports.mkdir(parents=True)
    good = {
        "SchemaVersion": 2,
        "ArtifactName": "secure-container-sandbox:phase2-sandbox-rc4",
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": "sha256:good"},
        "Results": [{"Target": "os", "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "LOW"}]}],
    }
    (reports / "vulnerability-report-good.json").write_text(json.dumps(good), encoding="utf-8")
    (reports / "vulnerability-report-invalid.json").write_text("{not json", encoding="utf-8")
    (reports / "vulnerability-report-malformed.json").write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
    bad_link_target = tmp_path / "outside.json"
    bad_link_target.write_text(json.dumps(good), encoding="utf-8")
    symlink = reports / "vulnerability-report-symlink.json"
    try:
        symlink.symlink_to(bad_link_target)
    except Exception:
        pass

    monkeypatch.setattr(p2, "PROJECT_ROOT", tmp_path)
    summary = _vuln_summary()
    related = {r["source"]: r for r in summary.get("related_reports", [])}
    assert "security/reports/vulnerability-report-good.json" in related
    assert related["security/reports/vulnerability-report-good.json"]["available"] is True
    assert related["security/reports/vulnerability-report-invalid.json"]["available"] is False
    assert related["security/reports/vulnerability-report-malformed.json"]["available"] is False
    if symlink.exists() or symlink.is_symlink():
        assert related["security/reports/vulnerability-report-symlink.json"]["available"] is False


def test_overview_integration_selects_current_sandbox_by_deployed_image_id_and_preserves_management(tmp_path, monkeypatch):
    # Use real reports (read-only) copied into an isolated temp project root (no modification of originals).
    sandbox = _load_real_report("vulnerability-report-sandbox-rc4-current.json")
    mgmt = _load_real_report("vulnerability-report-management-rc12.json")
    reports = tmp_path / "security" / "reports"
    reports.mkdir(parents=True)
    (reports / "vulnerability-report-sandbox-rc4-current.json").write_text(json.dumps(sandbox), encoding="utf-8")
    (reports / "vulnerability-report-management-rc12.json").write_text(json.dumps(mgmt), encoding="utf-8")

    # Add an older matching sandbox report to prove newest valid match wins.
    older = dict(sandbox)
    older["CreatedAt"] = "2026-12-07T00:00:00Z"
    (reports / "vulnerability-report-sandbox-rc4-old.json").write_text(json.dumps(older), encoding="utf-8")

    monkeypatch.setattr(p2, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(p2, "_read_jsonl", lambda *a, **k: [])
    if hasattr(p2, '_count_jsonl'): monkeypatch.setattr(p2, '_count_jsonl', lambda *a, **k: 0)

    deployed_image_id = sandbox["Metadata"]["ImageID"]
    deployed_image = sandbox["ArtifactName"]

    def fake_inspect():
        return {
            "available": True, "name": "scs-phase2-sandbox", "id": "abc123", "id_short": "abc123",
            "image": deployed_image, "image_id": deployed_image_id,
            "status": "running", "running": True, "health": "healthy", "source": "host_status_snapshot",
            "user": "100:101", "readonly_rootfs": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        }

    monkeypatch.setattr("monitoring.docker_adapter.inspect_container", fake_inspect)

    sess = {"user": {"id":"local-admin","username":"admin","role":"admin","is_admin":True,"mfa_enrolled":True,"mfa_verified":True,"permissions":["*"],"allowed_workloads":["scs-phase2-sandbox"],"status":"active"}}
    fn = p2.overview
    while hasattr(fn, '__wrapped__'):
        fn = fn.__wrapped__
    app = Flask(__name__)
    with app.test_request_context('/api/phase2/overview'):
        resp = fn(sess)
        if isinstance(resp, tuple): resp = resp[0]
        data = resp.get_json().get('data') or {}

    vuln = data.get('vulnerabilities') or {}
    assert vuln.get('evidence_status') == 'current_verified'
    assert vuln.get('current_for_deployed_image') is True
    assert vuln.get('available_for_current_image') is True
    assert vuln.get('deployed_image_id') == deployed_image_id
    assert vuln.get('report_image_id') == deployed_image_id
    assert vuln.get('total') == 7
    assert vuln.get('counts', {}).get('MEDIUM') == 5
    assert vuln.get('counts', {}).get('LOW') == 2
    assert str(vuln.get('source', '')).endswith('vulnerability-report-sandbox-rc4-current.json')

    related = vuln.get('related_reports') or []
    sources = [str(r.get('source')) for r in related]
    assert any('vulnerability-report-management-rc12.json' in s for s in sources)
    assert any('vulnerability-report-sandbox-rc4-old.json' in s for s in sources)


def test_overview_integration_unverified_when_deployed_image_id_missing(tmp_path, monkeypatch):
    sandbox = _load_real_report("vulnerability-report-sandbox-rc4-current.json")
    reports = tmp_path / "security" / "reports"
    reports.mkdir(parents=True)
    (reports / "vulnerability-report-sandbox-rc4-current.json").write_text(json.dumps(sandbox), encoding="utf-8")

    monkeypatch.setattr(p2, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(p2, "_read_jsonl", lambda *a, **k: [])
    if hasattr(p2, '_count_jsonl'): monkeypatch.setattr(p2, '_count_jsonl', lambda *a, **k: 0)

    def fake_inspect():
        return {"available": True, "name": "scs-phase2-sandbox", "status": "running", "running": True, "health": "healthy", "source": "host_status_snapshot", "image": "secure-container-sandbox:phase2-sandbox-rc4", "image_id": None}
    monkeypatch.setattr("monitoring.docker_adapter.inspect_container", fake_inspect)

    sess = {"user": {"id":"local-admin","username":"admin","role":"admin","is_admin":True,"mfa_enrolled":True,"mfa_verified":True,"permissions":["*"],"allowed_workloads":["scs-phase2-sandbox"],"status":"active"}}
    fn = p2.overview
    while hasattr(fn, '__wrapped__'):
        fn = fn.__wrapped__
    app = Flask(__name__)
    with app.test_request_context('/api/phase2/overview'):
        resp = fn(sess)
        if isinstance(resp, tuple): resp = resp[0]
        data = resp.get_json().get('data') or {}
    vuln = data.get('vulnerabilities') or {}
    assert vuln.get('evidence_status') == 'unverified_identity'
    assert vuln.get('available_for_current_image') is False
