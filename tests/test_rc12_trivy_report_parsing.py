import json
from pathlib import Path

from phase2.api import _classify_vuln_evidence, _vuln_report_summary, _vuln_summary


def test_actual_trivy_report_structure_parses_counts_and_image_id(tmp_path, monkeypatch):
    # Mimics actual sandbox Trivy report structure (native Trivy JSON).
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "secure-container-sandbox:phase2-sandbox-rc4",
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e",
            "RepoTags": ["secure-container-sandbox:phase2-sandbox-rc4"],
        },
        "Results": [
            {"Target": "os", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-1", "Severity": "MEDIUM"},
                {"VulnerabilityID": "CVE-2", "Severity": "MEDIUM"},
                {"VulnerabilityID": "CVE-3", "Severity": "MEDIUM"},
                {"VulnerabilityID": "CVE-4", "Severity": "MEDIUM"},
                {"VulnerabilityID": "CVE-5", "Severity": "MEDIUM"},
                {"VulnerabilityID": "CVE-6", "Severity": "LOW"},
                {"VulnerabilityID": "CVE-7", "Severity": "LOW"},
            ]},
            {"Target": "python", "Vulnerabilities": []},
        ],
    }
    p = tmp_path / "vulnerability-report-sandbox-rc4-current.json"
    p.write_text(json.dumps(report), encoding="utf-8")

    summary = _vuln_report_summary(p, "security/reports/vulnerability-report-sandbox-rc4-current.json")
    assert summary["available"] is True
    assert summary["image_id"] == "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e"
    assert summary["total"] == 7
    assert summary["counts"]["MEDIUM"] == 5
    assert summary["counts"]["LOW"] == 2
    assert summary["counts"]["CRITICAL"] == 0
    assert summary["counts"]["HIGH"] == 0

    classified = _classify_vuln_evidence(
        summary,
        "secure-container-sandbox:phase2-sandbox-rc4",
        "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e",
    )
    assert classified["current_for_deployed_image"] is True
    assert classified["available_for_current_image"] is True
    assert classified["total"] == 7


def test_vuln_summary_discovers_sandbox_rc4_current_report(tmp_path, monkeypatch):
    # Ensure candidate discovery finds the persistent current report filename.
    from phase2 import api as p2
    report = {
        "SchemaVersion": 2,
        "ArtifactName": "secure-container-sandbox:phase2-sandbox-rc4",
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e"},
        "Results": [{"Target": "os", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "Severity": "MEDIUM"},
            {"VulnerabilityID": "CVE-2", "Severity": "MEDIUM"},
            {"VulnerabilityID": "CVE-3", "Severity": "MEDIUM"},
            {"VulnerabilityID": "CVE-4", "Severity": "MEDIUM"},
            {"VulnerabilityID": "CVE-5", "Severity": "MEDIUM"},
            {"VulnerabilityID": "CVE-6", "Severity": "LOW"},
            {"VulnerabilityID": "CVE-7", "Severity": "LOW"},
        ]}],
    }
    sec_reports = tmp_path / "security" / "reports"
    sec_reports.mkdir(parents=True)
    (sec_reports / "vulnerability-report-sandbox-rc4-current.json").write_text(json.dumps(report), encoding="utf-8")
    monkeypatch.setattr(p2, "PROJECT_ROOT", tmp_path)

    summary = p2._vuln_summary()
    assert summary["available"] is True
    assert summary["label"] == "vulnerability-report-sandbox-rc4-current"
    assert summary["image_id"] == "sha256:953c0b7612bede7bec3574841636afa61792f097ef8aefc28ec5fa7fb458db5e"
    assert summary["total"] == 7
    assert summary["counts"]["MEDIUM"] == 5
    assert summary["counts"]["LOW"] == 2
