#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCS_DOCKER_BIN="${SCS_DOCKER_BIN:-/usr/bin/docker}"
SCS_STATUS_DIR="${SCS_STATUS_DIR:-/var/lib/scs-phase2/runtime_status}"
SCS_SANDBOX_CONTAINER="${SCS_SANDBOX_CONTAINER:-scs-phase2-sandbox}"
SCS_TRACE_CONTAINER="${SCS_TRACE_CONTAINER:-scs-phase2-tracee}"
SCS_ALLOW_WINDOWS_WRITABLE="${SCS_ALLOW_WINDOWS_WRITABLE:-0}"

log() {
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}
die() { log "ERROR: $*"; exit 1; }

case "$SCRIPT_DIR" in
  /mnt/*|/media/*)
    if [ "${SCS_ALLOW_WINDOWS_WRITABLE}" != "1" ]; then
      die "refusing_windows_writable_script_dir:$SCRIPT_DIR"
    fi
    log "WARN: using windows-writable script_dir because SCS_ALLOW_WINDOWS_WRITABLE=1 path=$SCRIPT_DIR"
    ;;
esac

if [[ "$SCS_DOCKER_BIN" == */* ]]; then
  [ -e "$SCS_DOCKER_BIN" ] || die "required command not found: $SCS_DOCKER_BIN"
else
  command -v "$SCS_DOCKER_BIN" >/dev/null 2>&1 || die "required command not found: $SCS_DOCKER_BIN"
fi
command -v python3 >/dev/null 2>&1 || die "required command not found: python3"

umask 027
out="$SCS_STATUS_DIR/runtime-status.json"

# Fail closed before any write: protected dir must already exist and be provisioned securely.
if [ -L "$SCS_STATUS_DIR" ] || [ -L "$out" ]; then
  die "status_path_symlink"
fi
if [ ! -d "$SCS_STATUS_DIR" ]; then
  die "status_dir_missing:$SCS_STATUS_DIR"
fi

python3 - "$out" "$SCS_STATUS_DIR" "$SCS_SANDBOX_CONTAINER" "$SCS_TRACE_CONTAINER" "$SCS_DOCKER_BIN" <<'PY'
import json, os, subprocess, sys, tempfile, time
from pathlib import Path

out = Path(sys.argv[1])
status_dir = Path(sys.argv[2])
sandbox_name, tracee_name, docker_bin = sys.argv[3:6]
GID = int(os.environ.get('SCS_EXPECTED_STATUS_GID', '101'))  # explicit numeric GID; RC10 runs as 100:101

def fail(msg):
    print(f"ERROR:{msg}", file=sys.stderr)
    raise SystemExit(2)

def run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.returncode, (p.stdout or '').strip(), (p.stderr or '').strip()
    except Exception as e:
        return 1, '', str(e)

def is_symlink(path: Path) -> bool:
    # Symlink-aware check that does not follow the final component.
    try:
        return path.is_symlink()
    except OSError:
        return False

def lstat_or_fail(path: Path, label: str):
    try:
        return path.lstat()
    except FileNotFoundError:
        fail(f"{label}_missing:{path}")
    except OSError as e:
        fail(f"{label}_lstat_failed:{path}:{type(e).__name__}")

def validate_status_dir(path: Path):
    if is_symlink(path):
        fail("status_dir_symlink:{0}".format(path))
    st = lstat_or_fail(path, "status_dir")
    import stat as _stat
    if not _stat.S_ISDIR(st.st_mode):
        fail(f"status_dir_not_directory:{path}")
    if st.st_uid != 0:
        fail(f"status_dir_owner_not_root:{path}:{st.st_uid}")
    if st.st_gid != GID:
        fail(f"status_dir_gid_not_{GID}:{path}:{st.st_gid}")
    expected_mode = int(os.environ.get('SCS_EXPECTED_STATUS_DIR_MODE', '0o750'), 8)
    if st.st_mode & 0o022:
        if not (os.name == 'nt' and os.environ.get('SCS_TEST_RELAX_ANCESTOR_PERMS') == '1'):
            fail(f"status_dir_group_or_world_writable:{path}:{oct(st.st_mode)}")
    if (st.st_mode & 0o777) != expected_mode:
        fail(f"status_dir_mode_not_{oct(expected_mode)}:{path}:{oct(st.st_mode)}")

def validate_ancestors(path: Path):
    # Validate existing ancestors; do not create or chmod them.
    relax_ancestor_perms = os.environ.get('SCS_TEST_RELAX_ANCESTOR_PERMS') == '1' and os.name == 'nt'
    for parent in path.resolve().parents:
        if str(parent) == str(parent.anchor):
            # root anchor; basic sanity only
            if is_symlink(parent):
                fail(f"ancestor_symlink:{parent}")
            st = lstat_or_fail(parent, "ancestor")
            if st.st_uid != 0:
                fail(f"ancestor_owner_not_root:{parent}:{st.st_uid}")
            if (not relax_ancestor_perms) and (st.st_mode & 0o022):
                fail(f"ancestor_unsafe_perms:{parent}:{oct(st.st_mode)}")
            continue
        if is_symlink(parent):
            fail(f"ancestor_symlink:{parent}")
        try:
            st = parent.lstat()
        except FileNotFoundError:
            fail(f"ancestor_missing:{parent}")
        except OSError as e:
            fail(f"ancestor_lstat_failed:{parent}:{type(e).__name__}")
        if st.st_uid != 0:
            fail(f"ancestor_owner_not_root:{parent}:{st.st_uid}")
        if (not relax_ancestor_perms) and (st.st_mode & 0o022):
            fail(f"ancestor_unsafe_perms:{parent}:{oct(st.st_mode)}")
    # Also reject symlinks in the non-resolved path components.
    p = Path(path.anchor)
    for part in Path(str(path)).parts[1:] if path.anchor else Path(str(path)).parts:
        p = p / part
        try:
            if p.exists() or is_symlink(p):
                if is_symlink(p):
                    fail(f"path_component_symlink:{p}")
        except OSError as e:
            fail(f"path_component_check_failed:{p}:{type(e).__name__}")

# Validate target paths before any write.
validate_ancestors(status_dir)
validate_status_dir(status_dir)
try:
    out_resolved_parent = out.resolve().parent
except Exception as e:
    fail(f"out_resolve_failed:{type(e).__name__}")
if out_resolved_parent != status_dir.resolve():
    fail("out_path_outside_status_dir")
if is_symlink(out):
    fail("out_symlink")

def inspect(name, include_security=False):
    rc, stdout, err = run([docker_bin, 'inspect', name])
    if rc != 0 or not stdout:
        return {'available': False, 'name': name, 'status': 'unavailable', 'reason': 'inspect_failed', 'error': (err or stdout or 'inspect_failed')[:300]}
    try:
        arr = json.loads(stdout); obj = arr[0] if isinstance(arr, list) and arr else None
    except Exception:
        return {'available': False, 'name': name, 'status': 'unavailable', 'reason': 'inspect_unparseable'}
    if not isinstance(obj, dict):
        return {'available': False, 'name': name, 'status': 'unavailable', 'reason': 'inspect_empty'}
    state = obj.get('State') or {}; cfg = obj.get('Config') or {}; hostcfg = obj.get('HostConfig') or {}
    item = {
        'available': True,
        'runtime': 'docker',
        'name': str(obj.get('Name') or '').lstrip('/') or name,
        'id': obj.get('Id'),
        'image': cfg.get('Image'),
        'image_id': obj.get('Image'),
        'running': bool(state.get('Running')),
        'status': state.get('Status'),
        'health': ((state.get('Health') or {}).get('Status')),
        'started_at': state.get('StartedAt'),
        'source': 'host_status_publisher_docker_inspect',
    }
    if include_security:
        item.update({
            'user': cfg.get('User'),
            'privileged': bool(hostcfg.get('Privileged')),
            'readonly_rootfs': bool(hostcfg.get('ReadonlyRootfs')),
            'cap_drop': hostcfg.get('CapDrop') or [],
            'cap_add': hostcfg.get('CapAdd') or [],
            'security_opt': hostcfg.get('SecurityOpt') or [],
            'networks': list(((obj.get('NetworkSettings') or {}).get('Networks') or {}).keys()),
            'labels': cfg.get('Labels') or {},
            'memory': hostcfg.get('Memory'),
            'nano_cpus': hostcfg.get('NanoCpus'),
            'pids_limit': hostcfg.get('PidsLimit'),
        })
    return item

payload = {
    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "source": "host_status_publisher_docker_inspect",
    "containers": [inspect(sandbox_name, include_security=True), inspect(tracee_name, include_security=False)],
}

fd = None
tmp_path = None
try:
    fd, tmp_name = tempfile.mkstemp(prefix='.runtime-status.', suffix='.tmp', dir=str(status_dir))
    tmp_path = Path(tmp_name)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
        fd = None
        json.dump(payload, f, indent=2, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    file_mode = int(os.environ.get('SCS_EXPECTED_STATUS_FILE_MODE', '0o640'), 8)
    chown_fn = getattr(os, 'chown', None)
    if chown_fn is None:
        if os.name == 'nt' and os.environ.get('SCS_TEST_ALLOW_NO_CHOWN') == '1':
            chown_fn = lambda _p, _u, _g: None
        else:
            fail('chown_unsupported')
    chown_fn(str(tmp_path), 0, GID)
    os.chmod(str(tmp_path), file_mode)
    st = tmp_path.lstat()
    if st.st_uid != 0 or st.st_gid != GID or (st.st_mode & 0o777) != file_mode:
        fail(f"tmp_perm_verification_failed uid={st.st_uid} gid={st.st_gid} mode={oct(st.st_mode)}")
    os.replace(str(tmp_path), str(out))
    tmp_path = None
    st = out.lstat()
    if st.st_uid != 0 or st.st_gid != GID or (st.st_mode & 0o777) != file_mode:
        fail(f"out_perm_verification_failed uid={st.st_uid} gid={st.st_gid} mode={oct(st.st_mode)}")
except SystemExit:
    try:
        if fd is not None:
            os.close(fd)
    except Exception:
        pass
    try:
        if tmp_path is not None and tmp_path.exists() and not tmp_path.is_symlink():
            tmp_path.unlink()
    except Exception:
        pass
    raise
except Exception as e:
    try:
        if fd is not None:
            os.close(fd)
    except Exception:
        pass
    try:
        if tmp_path is not None and tmp_path.exists() and not tmp_path.is_symlink():
            tmp_path.unlink()
    except Exception:
        pass
    fail(f"publish_failed:{type(e).__name__}:{e}")
PY

log "status_snapshot_published path=$out"
