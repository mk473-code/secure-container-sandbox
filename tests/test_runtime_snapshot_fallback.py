import json, os
from datetime import datetime, timezone

import monitoring.docker_adapter as da


def test_load_status_snapshot_reads_docker_runtime_snapshot(tmp_path, monkeypatch):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    snap = tmp_path / "runtime-status.json"
    snap.write_text(json.dumps({
        "generated_at": now,
        "source": "host_status_publisher_docker_inspect",
        "containers": [
            {"name": "scs-phase2-sandbox", "available": True, "status": "running", "health": "healthy"},
            {"name": "scs-phase2-tracee", "available": True, "status": "running"},
        ]
    }), encoding="utf-8")
    monkeypatch.setenv("SCS_SANDBOX_RUNTIME", "docker")
    monkeypatch.setattr(da, "STATUS_SNAPSHOT_FILE", str(snap))
    r = da._load_status_snapshot("scs-phase2-sandbox")
    assert isinstance(r, dict)
    assert r.get("available") is True
    assert r.get("status") == "running"
    assert r.get("snapshot_file") == str(snap)
    assert r.get("source") == "host_status_snapshot"
