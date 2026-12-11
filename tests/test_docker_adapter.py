import json
from pathlib import Path
from unittest import mock

from monitoring.docker_adapter import inspect_container, planned_response, security_control_summary, validate_target


def test_validate_target_happy_path():
    full_id = "abc123def456" + ("0" * 52)  # 64-hex full container id
    alert = {"container": "scs-phase2-sandbox", "container_id": full_id}
    container = {
        "available": True,
        "name": "scs-phase2-sandbox",
        "id": full_id,
        "image": "secure-container-sandbox:phase2-sandbox-rc4",
        "running": True,
        "status": "running",
        "labels": {
            "com.docker.compose.service": "sandbox",
            "com.docker.compose.project": "scs-phase2",
        },
    }
    ok, detail = validate_target(alert, container)
    assert ok is True, detail
    assert detail == "docker_target_valid"


def test_validate_target_rejects_mismatch():
    alert = {"container": "other", "container_id": "abc123"}
    container = {"available": True, "name": "scs-phase2-sandbox", "id": "abc123def456", "image": "secure-container-sandbox:phase2-sandbox-rc4", "running": True, "status": "running", "labels": {}}
    ok, _ = validate_target(alert, container)
    assert ok is False


def test_security_control_summary():
    c = {"user": "100:101", "readonly_rootfs": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "memory": 268435456, "nano_cpus": 500000000, "pids_limit": 128}
    s = security_control_summary(c)
    assert s["runAsNonRoot"] is True
    assert s["readOnlyRootFilesystem"] is True
    assert s["capabilitiesDropAll"] is True
    assert s["noNewPrivileges"] is True


def test_planned_response_is_dry_run(monkeypatch):
    fake = {"available": True, "name": "scs-phase2-sandbox", "id": "abc123def456", "id_short": "abc123def456", "image": "secure-container-sandbox:phase2-sandbox-rc4", "image_id": "sha256:deadbeef", "running": True, "status": "running", "health": "healthy", "labels": {"com.docker.compose.service": "sandbox", "com.docker.compose.project": "scs-phase2"}, "user": "100:101", "readonly_rootfs": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "memory": 0, "nano_cpus": 0, "pids_limit": 0}
    monkeypatch.setattr("monitoring.docker_adapter.inspect_container", lambda name='scs-phase2-sandbox', timeout=20: fake)
    monkeypatch.setattr("monitoring.docker_adapter.docker_engine_identity", lambda timeout=10: {"available": True, "context": "default", "engine_id": "eng1", "server_name": "docker-host", "server_address": "local-unix/default"})
    monkeypatch.setattr("monitoring.docker_adapter.validate_alert_freshness", lambda alert, now=None: (True, "alert_fresh"))
    plan = planned_response({"container": "scs-phase2-sandbox", "container_id": "abc123", "time": "2026-12-08T00:00:00+00:00"})
    assert plan["dry_run"] is True
    assert plan["destructive_action_performed"] is False
    assert plan["target_validation"]["ok"] is True
    assert plan["engine_identity"]["ok"] is True
    assert plan["alert_freshness"]["ok"] is True
    assert plan["validation_ok"] is True


def test_planned_response_rejects_stale_alert(monkeypatch):
    fake = {"available": True, "name": "scs-phase2-sandbox", "id": "abc123def456", "id_short": "abc123def456", "image": "secure-container-sandbox:phase2-sandbox-rc4", "image_id": "sha256:deadbeef", "running": True, "status": "running", "health": "healthy", "labels": {"com.docker.compose.service": "sandbox", "com.docker.compose.project": "scs-phase2"}, "user": "100:101", "readonly_rootfs": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "memory": 0, "nano_cpus": 0, "pids_limit": 0}
    monkeypatch.setattr("monitoring.docker_adapter.inspect_container", lambda name='scs-phase2-sandbox', timeout=20: fake)
    monkeypatch.setattr("monitoring.docker_adapter.docker_engine_identity", lambda timeout=10: {"available": True, "context": "default", "engine_id": "eng1", "server_name": "docker-host", "server_address": "local-unix/default"})
    monkeypatch.setattr("monitoring.docker_adapter.validate_alert_freshness", lambda alert, now=None: (False, "alert_stale age_seconds=9999 max=900"))
    plan = planned_response({"container": "scs-phase2-sandbox", "container_id": "abc123", "time": "2020-01-01T00:00:00+00:00"})
    assert plan["dry_run"] is True
    assert plan["destructive_action_performed"] is False
    assert plan["validation_ok"] is False
    assert plan["alert_freshness"]["ok"] is False
    assert plan["planned_action"] == "no_action"


def test_compose_phase2_has_required_hardening():
    text = Path("docker-compose.phase2.yml").read_text(encoding="utf-8")
    for needle in [
        "127.0.0.1:5500:8080",  # published via proxy, not direct sandbox mapping
        "127.0.0.1:5001:5000",
        "read_only: true",
        "no-new-privileges:true",
        "cap_drop:",
        "- ALL",
        "user: \"100:101\"",
        "sandbox_internal",
        "internal: true",
        "sandbox_proxy:",
        "secure-container-sandbox:phase2-proxy-patched",
        "dockerfile: phase2/Dockerfile.sandbox-proxy",
        "./phase2/sandbox-proxy.conf:/etc/nginx/conf.d/default.conf:ro",
        "sandbox_ingress",
        "RESPONSE_HEALTH_URL: http://sandbox_proxy:8080/health",
        "SCS_PHASE2_STATE_DIR: /app/monitoring/phase2",
    ]:
        assert needle in text
    # sandbox must not have direct host port mapping
    sandbox_block = text.split("  sandbox_proxy:")[0]
    assert "127.0.0.1:5500:5000" not in sandbox_block
    # management must not share sandbox_internal (prevents sandbox -> management API access)
    mgmt_block = text.split("  management:")[1]
    mgmt_networks = mgmt_block.split("networks:")[1].split("depends_on:")[0]
    assert "- sandbox_internal" not in mgmt_networks
    assert "- sandbox_ingress" in mgmt_networks
    assert "- management_external" in mgmt_networks
    # no docker socket mount into app containers
    assert "/var/run/docker.sock" not in text
    assert "docker.sock" not in text


def test_sandbox_proxy_config_forwards_only_to_sandbox():
    text = Path("phase2/sandbox-proxy.conf").read_text(encoding="utf-8")
    # Stable container_name upstream avoids stale compose service alias after recovery.
    assert "set $sandbox_upstream http://scs-phase2-sandbox:5000;" in text
    assert "proxy_pass $sandbox_upstream;" in text
    assert "resolver 127.0.0.11" in text
    assert "listen 8080;" in text
    assert "server_tokens off;" in text
    assert "location = /healthz" in text
    # should not expose management upstream
    assert "5001" not in text
    assert "management" not in text.lower()


def test_management_dockerfile_has_deterministic_non_root_identity():
    text = Path("Dockerfile").read_text(encoding="utf-8")
    # Robust UID/GID handling: reuse existing safe 100:101 assignments, fail closed on incompatible identity.
    assert "gid=101; uid=100;" in text
    assert "existing_group=" in text
    assert "existing_user_gid=" in text
    assert "UID $uid exists with incompatible GID" in text
    assert "refusing privileged gid" in text
    assert "scs-runtime-identity user=" in text
    assert "USER 100:101" in text
    assert "chown -R 100:101 /app /website" in text
    assert "chown -R 100:101 /app /website /website-phase2" in text
    # no secrets baked in / no host docker socket tooling
    assert "docker.sock" not in text.lower()
    # management copies only code assets (runtime state mounted)
    mgmt = text.split("FROM base AS management")[1]
    assert "COPY r2_archive/ ./r2_archive/" in mgmt
    assert "COPY phase2/ ./phase2/" in mgmt
    assert "COPY website-phase2/ /website-phase2/" in mgmt
