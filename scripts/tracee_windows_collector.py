
#!/usr/bin/env python3
"""Windows-compatible continuous Tracee collector (bounded, sandbox-filtered).

- Reuses Tracee 0.24.1 eBPF in a Docker container (proven on this host).
- Collects only execve (minimal required runtime event type).
- Resolves actual sandbox pod identity from kind/crictl (trusted local state).
- Accepts events ONLY when they match sandbox pod identity (hostname+cgroup path).
- Rejects unknown identities and unrelated host events before persistence.
- Bounded memory (deque), dedup, rate limit, and automatic restart on tracee exit.
- Persists only matched alerts to existing monitoring/alerts/alert-log.jsonl.
"""
from __future__ import annotations
import json, os, re, subprocess, time, hashlib, sys, signal
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALERT_LOG = ROOT / "monitoring" / "alerts" / "alert-log.jsonl"
STATE_FILE = ROOT / "monitoring" / "alerts" / "tracee-windows-collector-state.json"
LOG_FILE = ROOT / "logs" / "tracee-windows-collector.log"
SNAPSHOT_FILE = ROOT / "data" / "host_status_snapshot.json"
TRACEe_IMAGE = os.environ.get("SCS_TRACEE_IMAGE", "aquasec/tracee:0.24.1")
KIND_NODE = os.environ.get("SCS_KIND_NODE", "scs-phase2-control-plane")
K8S_CTX = os.environ.get("SCS_K8S_CONTEXT", "kind-scs-phase2")
NS = os.environ.get("SCS_SANDBOX_NS", "secure-container-sandbox")
POD = os.environ.get("SCS_SANDBOX_POD", "secure-container-sandbox-cb55bb846-dw52x")
CONTAINER_NAME = os.environ.get("SCS_SANDBOX_CONTAINER", "sandbox-app")
ENGINE_ID = os.environ.get("SCS_DOCKER_EXPECTED_ENGINE_ID", "034b400f-b2f0-4115-a377-77f9773fec32")
POLL_SECONDS = 5
MAX_DEDUP = 5000
MAX_RATE_PER_MIN = 120
RESTART_DELAY = 10
STOP = False


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"{ts} {msg}"
    print(line, flush=True)
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as f: f.write(line + "\n")
    except Exception:
        pass


def _run(cmd, timeout=15):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def get_engine_id() -> str:
    r = _run(["docker", "info", "--format", "{{.ID}}"], timeout=15)
    return (r.stdout or "").strip()


def resolve_sandbox_identity() -> dict:
    # Trusted local resolution only. Uses immutable container ID + pod UID + cgroup IDs.
    r = _run(["docker", "exec", KIND_NODE, "sh", "-c",
              f"CID=$(crictl ps --name {CONTAINER_NAME} -q | head -1); "
              "PODID=$(crictl inspect $CID 2>/dev/null | grep podSandboxId | head -1 | grep -o '[a-f0-9]\\{8,\\}'); "
              "CGPATH=$(find /sys/fs/cgroup -name \"*${CID}*\" -type d 2>/dev/null | head -1); "
              "CGID=$(stat -c %i \"$CGPATH\" 2>/dev/null); "
              "CHILD_IDS=$(find \"$CGPATH\" -type d 2>/dev/null | while read d; do stat -c %i \"$d\" 2>/dev/null; done | tr '\\n' ','); "
              "echo CID=$CID; echo PODID=$PODID; echo CGPATH=$CGPATH; echo CGID=$CGID; echo CHILD_IDS=$CHILD_IDS"], timeout=25)
    out = (r.stdout or "")
    m_cid = re.search(r"CID=([a-f0-9]{12,})", out)
    m_pod = re.search(r"PODID=([a-f0-9]{8,})", out)
    m_cgpath = re.search(r"CGPATH=(.+)", out)
    m_cgid = re.search(r"CGID=([0-9]+)", out)
    m_child = re.search(r"CHILD_IDS=([0-9,]+)", out)
    container_id = m_cid.group(1) if m_cid else ""
    pod_sandbox_id = m_pod.group(1) if m_pod else ""
    cgroup_path = m_cgpath.group(1).strip() if m_cgpath else ""
    cgroup_ids = set()
    if m_cgid: cgroup_ids.add(int(m_cgid.group(1)))
    if m_child:
        for part in m_child.group(1).split(','):
            part = part.strip()
            if part.isdigit(): cgroup_ids.add(int(part))
    pod_hostname = POD
    pod_hostname_short = POD[:15]
    if not container_id or not cgroup_path or not cgroup_ids:
        raise RuntimeError(f"sandbox_identity_unresolved:{out[:250]}")
    return {
        "pod_name": POD,
        "pod_hostname": pod_hostname,
        "pod_hostname_short": pod_hostname_short,
        "container_id": container_id,
        "pod_sandbox_id": pod_sandbox_id,
        "cgroup_path": cgroup_path,
        "cgroup_ids": sorted(cgroup_ids),
        "namespace": NS,
        "container_name": CONTAINER_NAME,
        "resolved_at": datetime.now(timezone.utc).isoformat(),
    }


def event_matches_sandbox(ev: dict, ident: dict) -> tuple[bool, str]:
    # Strict identity: must match actual sandbox pod hostname AND sandbox cgroup identity.
    host = str(ev.get("hostName") or "")
    allowed_hosts = {ident["pod_hostname"], ident["pod_hostname_short"], ident["pod_hostname"][:15]}
    if host not in allowed_hosts:
        return False, "hostname_mismatch"
    ev_name = str(ev.get("eventName") or "")
    if ev_name not in ("execve", "sched_process_exec"):
        return False, "event_type_not_allowed"
    args = ev.get("args") or []
    pathname = ""
    for a in args:
        if isinstance(a, dict) and a.get("name") == "pathname":
            pathname = str(a.get("value") or "")
    if not pathname:
        return False, "missing_pathname"
    # Immutable cgroup identity check (reject spoofed hostname / unrelated cgroup)
    allowed_cgids = set(int(x) for x in (ident.get("cgroup_ids") or []) if isinstance(x, int) or str(x).isdigit())
    ev_cgid = ev.get("cgroupId")
    if not allowed_cgids:
        return False, "identity_unverified"
    if not isinstance(ev_cgid, int):
        return False, "missing_cgroup_id"
    if ev_cgid not in allowed_cgids:
        # refresh hint handled by caller; reject now
        return False, "cgroup_mismatch"
    return True, "sandbox_identity_match"


def normalize_alert(ev: dict, ident: dict) -> dict:
    args = ev.get("args") or []
    pathname = ""; argv = []
    for a in args:
        if isinstance(a, dict) and a.get("name") == "pathname": pathname = str(a.get("value") or "")
        if isinstance(a, dict) and a.get("name") == "argv" and isinstance(a.get("value"), list): argv = [str(x) for x in a.get("value")[:10]]
    ts = ev.get("timestamp")
    # tracee timestamp is ns
    if isinstance(ts, (int, float)) and ts > 1e12:
        iso = datetime.fromtimestamp(ts/1e9, tz=timezone.utc).isoformat()
    else:
        iso = datetime.now(timezone.utc).isoformat()
    cmd = " ".join(argv) if argv else pathname
    rule = "Sandbox Exec Observed"
    sev = "INFO"
    base = "sh -c " + " ".join(argv[2:]) if len(argv) >= 3 and argv[0] in ("sh","bash") and argv[1] == "-c" else cmd
    low = base.lower()
    if any(x in low for x in ["nc ", "ncat", "socat", "curl ", "wget "]):
        rule, sev = "Sandbox Unexpected Binary Execution", "WARNING"
    if any(x in low for x in ["apk ", "apt", "yum", "pip install"]):
        rule, sev = "Sandbox Package Manager Execution", "WARNING"
    if any(x in low for x in ["/etc/shadow", "/etc/sudoers", "id_rsa", ".ssh"]):
        rule, sev = "Sandbox Sensitive File Access", "CRITICAL"
    return {
        "timestamp": iso,
        "rule": rule,
        "priority": sev,
        "severity": sev,
        "source": "tracee",
        "engine": "tracee",
        "output": f"Tracee exec in sandbox pod (pod={ident['pod_name']} ns={ident['namespace']} container={ident['container_name']} cmd={cmd[:300]})",
        "tags": ["sandbox","runtime","tracee","windows_collector", ev_name_or_exec(ev)],
        "container_id": ident["container_id"],
        "pod_name": ident["pod_name"],
        "namespace": ident["namespace"],
        "pathname": pathname[:300],
        "argv": argv,
        "hostProcessId": ev.get("hostProcessId"),
        "cgroupId": ev.get("cgroupId"),
    }

def ev_name_or_exec(ev):
    return str(ev.get("eventName") or "execve")


def append_alert(alert: dict) -> None:
    ALERT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with ALERT_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(alert, ensure_ascii=False) + "\n")


def load_state():
    if STATE_FILE.exists():
        try: return json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception: return {}
    return {}

def save_state(st):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(st, indent=2), encoding="utf-8")

def update_snapshot(running: bool, health: str, detail: str, last_event_at: str | None = None):
    SNAPSHOT_FILE.parent.mkdir(parents=True, exist_ok=True)
    snap = {}
    if SNAPSHOT_FILE.exists():
        try: snap = json.loads(SNAPSHOT_FILE.read_text(encoding='utf-8'))
        except Exception: snap = {}
    if not isinstance(snap, dict): snap = {}
    services = snap.get('services')
    if not isinstance(services, list): services = []
    services = [s for s in services if not (isinstance(s, dict) and s.get('name') == 'scs-phase2-tracee')]
    services.append({
        'name': 'scs-phase2-tracee',
        'running': bool(running),
        'health': health,
        'detail': detail,
        'last_event_at': last_event_at,
        'updated_at': datetime.now(timezone.utc).isoformat(),
    })
    snap['services'] = services
    snap['generated_at'] = datetime.now(timezone.utc).isoformat()
    tmp = SNAPSHOT_FILE.with_suffix('.json.tmp')
    tmp.write_text(json.dumps(snap, indent=2), encoding='utf-8')
    tmp.replace(SNAPSHOT_FILE)


def start_tracee():
    # Remove stale test container if any
    subprocess.run(["docker","rm","-f","scs-tracee-collector"], capture_output=True, text=True, timeout=20)
    cmd = [
        "docker","run","--name","scs-tracee-collector","--rm",
        "--privileged","--pid=host",
        "-v","/etc/os-release:/etc/os-release-host:ro",
        "-v","/lib/modules:/lib/modules:ro",
        "-v","/usr/src:/usr/src:ro",
        "-v","/sys/kernel/debug:/sys/kernel/debug",
        TRACEe_IMAGE,
        "--output","json",
        "--events","execve",
    ]
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")


def main():
    global STOP
    def _sig(*a): 
        global STOP; STOP=True
    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    engine = get_engine_id()
    if not engine:
        log("FATAL docker_engine_unavailable"); return 2
    if ENGINE_ID and engine != ENGINE_ID:
        log(f"FATAL engine_id_mismatch expected={ENGINE_ID} actual={engine}"); return 2
    ident = resolve_sandbox_identity()
    log(f"collector_start engine={engine} pod={ident['pod_name']} container={ident['container_id'][:12]} cgroup={ident['cgroup_path']}")

    dedup = deque(maxlen=MAX_DEDUP)
    dedup_set = set()
    rate_window = deque(maxlen=MAX_RATE_PER_MIN)
    state = load_state()
    state.update({"engine_id": engine, "sandbox_container_id": ident["container_id"], "pod": ident["pod_name"], "started_at": datetime.now(timezone.utc).isoformat()})
    save_state(state)

    last_identity_refresh = time.time()
    while not STOP:
        proc = None
        try:
            # Refresh identity before start (pod restart safe)
            try:
                ident = resolve_sandbox_identity()
                log(f"identity_resolved pod={ident['pod_name']} container={ident['container_id'][:12]} cgroups={len(ident.get('cgroup_ids',[]))}")
            except Exception as ie:
                log(f"identity_resolve_failed {ie}")
                update_snapshot(False, "identity_unresolved", str(ie), state.get('last_match_at'))
                time.sleep(RESTART_DELAY)
                continue
            proc = start_tracee()
            log("tracee_started")
            update_snapshot(True, "running", f"tracee collector running; pod={ident['pod_name']} container={ident['container_id'][:12]}", state.get('last_match_at'))
            for line in proc.stdout:
                if STOP: break
                if time.time() - last_identity_refresh > 120:
                    try:
                        ident = resolve_sandbox_identity()
                        last_identity_refresh = time.time()
                    except Exception as ie:
                        log(f"identity_refresh_failed {ie}")
                line=line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                ok, reason = event_matches_sandbox(ev, ident)
                if not ok:
                    # on cgroup mismatch, try one refresh (pod restart case)
                    if reason == "cgroup_mismatch":
                        try:
                            ident = resolve_sandbox_identity()
                            last_identity_refresh = time.time()
                            ok, reason = event_matches_sandbox(ev, ident)
                        except Exception:
                            ok = False
                    if not ok:
                        continue
                # dedup
                key = hashlib.sha256(json.dumps({
                    "t": ev.get("timestamp"), "p": ev.get("hostProcessId"), "n": ev.get("eventName"),
                    "a": (ev.get("args") or [])[:2], "c": ev.get("cgroupId")
                }, sort_keys=True, default=str).encode()).hexdigest()
                if key in dedup_set:
                    continue
                # rate limit
                now = time.time()
                while rate_window and now - rate_window[0] > 60:
                    old = rate_window.popleft()
                if len(rate_window) >= MAX_RATE_PER_MIN:
                    continue
                dedup.append(key); dedup_set.add(key)
                while len(dedup_set) > MAX_DEDUP:
                    # deque maxlen already bounds; rebuild set occasionally
                    dedup_set = set(dedup)
                    break
                rate_window.append(now)
                alert = normalize_alert(ev, ident)
                append_alert(alert)
                state["last_match_at"] = alert["timestamp"]
                state["matched_count"] = int(state.get("matched_count", 0)) + 1
                update_snapshot(True, "running", f"tracee collector running; matched={state['matched_count']}", state.get('last_match_at'))
                if int(state["matched_count"]) % 10 == 0:
                    save_state(state)
        except Exception as e:
            log(f"collector_error {e}")
        finally:
            try:
                if proc and proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(timeout=10)
                    except Exception: proc.kill()
            except Exception:
                pass
            subprocess.run(["docker","rm","-f","scs-tracee-collector"], capture_output=True, text=True, timeout=20)
            save_state(state)
            if STOP:
                update_snapshot(False, "stopped", "collector stopped", state.get('last_match_at'))
            else:
                update_snapshot(False, "restarting", "tracee restarting", state.get('last_match_at'))
        if not STOP:
            log(f"tracee_restart_in_{RESTART_DELAY}s")
            time.sleep(RESTART_DELAY)
    log("collector_stop")
    save_state(state)
    return 0

if __name__ == "__main__":
    sys.exit(main())
