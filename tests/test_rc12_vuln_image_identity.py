import json
from pathlib import Path

from phase2.api import _classify_vuln_evidence, _vuln_report_summary


def _report(tmp_path, name, artifact, image_id):
    p = tmp_path / name
    p.write_text(json.dumps({
        "ArtifactName": artifact,
        "ArtifactType": "container_image",
        "CreatedAt": "2026-12-08T00:00:00Z",
        "Metadata": {"ImageID": image_id, "RepoTags": [artifact]},
        "Results": [],
    }), encoding="utf-8")
    return p


def test_vuln_report_summary_extracts_image_id(tmp_path):
    p = _report(tmp_path, "r.json", "secure-container-sandbox:phase2-sandbox-rc4", "sha256:aaa")
    s = _vuln_report_summary(p, "r.json")
    assert s["available"] is True
    assert s["artifact"] == "secure-container-sandbox:phase2-sandbox-rc4"
    assert s["image_id"] == "sha256:aaa"


def test_matching_image_identity_is_current():
    selected = {"available": True, "artifact": "secure-container-sandbox:phase2-sandbox-rc4", "image_id": "sha256:aaa", "total": 0}
    out = _classify_vuln_evidence(selected, "secure-container-sandbox:phase2-sandbox-rc4", "sha256:aaa")
    assert out["current_for_deployed_image"] is True
    assert out["available_for_current_image"] is True
    assert out["evidence_status"] == "current_verified"


def test_mismatched_image_identity_is_historical_not_current():
    selected = {"available": True, "artifact": "secure-container-sandbox:phase2-management-rc8", "image_id": "sha256:old", "total": 0}
    out = _classify_vuln_evidence(selected, "secure-container-sandbox:phase2-sandbox-rc4", "sha256:new")
    assert out["current_for_deployed_image"] is False
    assert out["available_for_current_image"] is False
    assert out["evidence_status"] == "historical_mismatch"
    assert out["reason"] == "scan_image_id_mismatch"


def test_missing_identity_is_unverified():
    selected = {"available": True, "artifact": "secure-container-sandbox:phase2-sandbox-rc4", "image_id": None, "total": 0}
    out = _classify_vuln_evidence(selected, "secure-container-sandbox:phase2-sandbox-rc4", "sha256:aaa")
    assert out["current_for_deployed_image"] is False
    assert out["available_for_current_image"] is False
    assert out["evidence_status"] == "unverified_identity"


def test_identical_tags_different_image_ids_not_current():
    # Same mutable tag, different immutable IDs => must NOT be treated as current.
    selected = {"available": True, "artifact": "secure-container-sandbox:phase2-sandbox-rc4", "image_id": "sha256:reportold", "total": 0}
    out = _classify_vuln_evidence(selected, "secure-container-sandbox:phase2-sandbox-rc4", "sha256:deployednew")
    assert out["current_for_deployed_image"] is False
    assert out["available_for_current_image"] is False
    assert out["evidence_status"] == "historical_mismatch"
