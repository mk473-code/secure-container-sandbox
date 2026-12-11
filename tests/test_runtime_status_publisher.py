import json, os, shutil, stat, subprocess, sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PUB = ROOT / "phase2" / "linux" / "scs-phase2-status-publisher.sh"
SVC = ROOT / "phase2" / "linux" / "systemd" / "scs-phase2-status-publisher.service"
TMR = ROOT / "phase2" / "linux" / "systemd" / "scs-phase2-status-publisher.timer"
BASH = Path(r"C:\Program Files\Git\bin\bash.exe")


def _run_publisher(tmp_path: Path, *, status_dir: Path = None, docker_script: str = None, env_extra: dict = None, out_name: str = "runtime-status.json"):
    status_dir = status_dir or (tmp_path / "runtime_status")
    status_dir.mkdir(parents=True, exist_ok=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    # python3 shim for Git Bash
    py = bin_dir / "python3"
    py.write_text(f"#!/usr/bin/env bash\nexec '{sys.executable.replace(chr(92), '/')}' \"$@\"\n", encoding="utf-8")
    # mock docker
    docker = bin_dir / "docker"
    docker_script = docker_script or """#!/usr/bin/env bash
if [[ "$1" == "inspect" ]]; then
  name="$2"
  if [[ "$name" == "scs-phase2-sandbox" ]]; then
    cat <<'JSON'
[{"Name":"/scs-phase2-sandbox","Id":"abc123","Image":"sha256:img","Created":"2026-01-01T00:00:00Z","State":{"Running":true,"Status":"running","Health":{"Status":"healthy"},"StartedAt":"2026-01-01T00:00:00Z"},"Config":{"Image":"secure-container-sandbox:phase2-sandbox-rc4","User":"100:101","Labels":{"com.docker.compose.project":"scs-phase2","com.docker.compose.service":"sandbox"}},"HostConfig":{"Privileged":false,"ReadonlyRootfs":true,"CapDrop":["ALL"],"CapAdd":[],"SecurityOpt":["no-new-privileges:true","seccomp=default"],"Memory":536870912,"NanoCpus":1000000000,"PidsLimit":256},"NetworkSettings":{"Networks":{"scs-phase2_sandbox_internal":{}}}}]
JSON
    exit 0
  fi
  if [[ "$name" == "scs-phase2-tracee" ]]; then
    cat <<'JSON'
[{"Name":"/scs-phase2-tracee","Id":"def456","Image":"sha256:tracee","Created":"2026-01-01T00:00:00Z","State":{"Running":true,"Status":"running","StartedAt":"2026-01-01T00:00:00Z"},"Config":{"Image":"tracee:latest","User":"","Labels":{}},"HostConfig":{"Privileged":false,"ReadonlyRootfs":false},"NetworkSettings":{"Networks":{}}}]
JSON
    exit 0
  fi
fi
echo "unexpected" >&2
exit 1
"""
    docker.write_text(docker_script, encoding="utf-8")
    docker_cmd = bin_dir / ("docker.cmd" if os.name == 'nt' else "docker")
    if os.name == 'nt':
        docker_cmd.write_text('@echo off\r\n"' + str(BASH) + '" "%~dp0docker" %*\r\n', encoding='utf-8')
    else:
        docker_cmd.write_text(docker_script, encoding='utf-8')
        os.chmod(docker_cmd, 0o755)

    env = os.environ.copy()
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    env["SCS_STATUS_DIR"] = str(status_dir).replace('\\', '/')
    env["SCS_DOCKER_BIN"] = str(docker_cmd).replace('\\', '/')
    env["SCS_SANDBOX_CONTAINER"] = "scs-phase2-sandbox"
    env["SCS_TRACE_CONTAINER"] = "scs-phase2-tracee"
    # Windows lstat gives uid/gid 0 and 0777 modes; use secure defaults on Linux.
    if os.name == 'nt':
        env.setdefault("SCS_EXPECTED_STATUS_GID", "0")
        env.setdefault("SCS_EXPECTED_STATUS_DIR_MODE", "0o777")
        env.setdefault("SCS_EXPECTED_STATUS_FILE_MODE", "0o666")
        env.setdefault("SCS_TEST_ALLOW_NO_CHOWN", "1")
        env.setdefault("SCS_TEST_RELAX_ANCESTOR_PERMS", "1")
    if env_extra:
        env.update(env_extra)

    cmd = [str(BASH), str(PUB).replace('\\', '/')]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
    return p, status_dir / out_name


def test_publisher_has_no_bom_and_uses_lf():
    b = PUB.read_bytes()
    assert not b.startswith(b"\xef\xbb\xbf")
    assert b"\r" not in b
    assert b.endswith(b"\n")


def test_publisher_static_safety_contracts():
    s = PUB.read_text(encoding="utf-8")
    assert "tempfile.mkstemp(" in s
    assert "os.replace(str(tmp_path), str(out))" in s
    assert "out + '.tmp'" not in s
    assert "ensure_runtime_layout" not in s
    assert "mkdir -p" not in s
    assert "Path.lexists" not in s and "lexists()" not in s
    assert "GID = int(os.environ.get('SCS_EXPECTED_STATUS_GID', '101'))" in s
    assert "status_dir_mode_not_" in s
    assert "status_path_symlink" in s
    assert "ancestor_symlink" in s
    assert "group_or_world_writable" in s
    assert "owner_not_root" in s


@pytest.mark.skipif(not BASH.exists(), reason="bash not available")
def test_successful_publication_with_mocked_docker(tmp_path):
    p, out = _run_publisher(tmp_path)
    assert p.returncode == 0, p.stdout + p.stderr
    assert out.exists()
    obj = json.loads(out.read_text(encoding="utf-8"))
    assert obj["source"] == "host_status_publisher_docker_inspect"
    assert isinstance(obj["generated_at"], str) and obj["generated_at"].endswith("Z")
    assert len(obj["containers"]) == 2
    sandbox = obj["containers"][0]
    tracee = obj["containers"][1]
    assert sandbox["name"] == "scs-phase2-sandbox"
    assert sandbox["privileged"] is False
    assert sandbox["readonly_rootfs"] is True
    assert sandbox["cap_drop"] == ["ALL"]
    assert sandbox["security_opt"] == ["no-new-privileges:true", "seccomp=default"]
    assert sandbox["running"] is True
    assert tracee["name"] == "scs-phase2-tracee"
    assert tracee["available"] is True
    # no temp files left behind
    leftovers = list(out.parent.glob('.runtime-status.*.tmp'))
    assert leftovers == []


@pytest.mark.skipif(not BASH.exists(), reason="bash not available")
def test_symlink_rejection(tmp_path):
    status_dir = tmp_path / "real"
    status_dir.mkdir()
    link = tmp_path / "runtime_status"
    try:
        link.symlink_to(status_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported")
    p, out = _run_publisher(tmp_path, status_dir=link)
    assert p.returncode != 0
    assert not out.exists()
    assert "symlink" in (p.stdout + p.stderr).lower()


@pytest.mark.skipif(not BASH.exists(), reason="bash not available")
def test_unsafe_ownership_rejection(tmp_path):
    # On Windows actual gid is 0; expect 101 so it fails closed. On Linux actual gid may vary;
    # we force expected gid mismatch.
    env = {"SCS_EXPECTED_STATUS_GID": "999"}
    p, out = _run_publisher(tmp_path, env_extra=env)
    assert p.returncode != 0
    assert not out.exists()
    combined = p.stdout + p.stderr
    assert "gid_not_999" in combined or "owner_not_root" in combined or "status_dir_" in combined


@pytest.mark.skipif(not BASH.exists(), reason="bash not available")
def test_failure_cleanup_removes_temp_file(tmp_path):
    # Force permission verification failure after temp file is created.
    # On Windows actual file mode becomes 0666; expect 0640 to trigger fail-closed.
    # On Linux actual becomes 0640 by default; expect 0600 to trigger mismatch.
    bad_mode = "0o640" if os.name == 'nt' else "0o600"
    env = {"SCS_EXPECTED_STATUS_FILE_MODE": bad_mode}
    p, out = _run_publisher(tmp_path, env_extra=env)
    assert p.returncode != 0
    assert not out.exists()
    leftovers = list((tmp_path / "runtime_status").glob('.runtime-status.*.tmp'))
    assert leftovers == []
    combined = p.stdout + p.stderr
    assert "perm_verification_failed" in combined or "publish_failed" in combined


def test_systemd_publisher_service_and_timer_present_and_independent():
    svc = SVC.read_text(encoding="utf-8")
    tmr = TMR.read_text(encoding="utf-8")
    assert "ExecStart=/usr/local/lib/scs-phase2/scs-phase2-status-publisher.sh" in svc
    assert "User=root" in svc
    assert "Environment=SCS_STATUS_DIR=/var/lib/scs-phase2/runtime_status" in svc
    assert "OnUnitActiveSec=60sec" in tmr
    assert "Unit=scs-phase2-status-publisher.service" in tmr
    assert "WantedBy=timers.target" in tmr
    assert "watchdog" not in svc.lower()
    assert "recovery" not in svc.lower()
    assert "watchdog" not in tmr.lower()
    assert "recovery" not in tmr.lower()
