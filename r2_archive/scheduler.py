"""Lightweight, reliable host-side R2 synchronization scheduler.

Not a Windows service, systemd unit, container, heavyweight daemon, or
Flask background thread. One host process, one advisory lock, one SQLite
ledger, one graceful-stop mechanism, timestamped lifecycle logging, and a
60-second default interval. Kubernetes cannot reach Cloudflare R2; run on
the host next to evidence producers.

Credentials are never printed or logged. Lifecycle events contain only
safe metadata and sanitized error codes.
"""

from __future__ import annotations

import csv
import io
import json
import os
import signal
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .client import _safe_message
from .config import load_config
from .ledger import Ledger
from .locking import (FileLock, SCHEDULER_MARKER, is_locked,
                      process_command_line, process_identity_matches,
                      process_start_token, read_pid, remove_pid, write_pid)
from .sync import clear_stop, run_sync

STATE_FILE = "scheduler.json"
LOCK_FILE = "scheduler.lock"
PID_FILE = "scheduler.pid"
STOP_FILE = "scheduler.stop"
LIFECYCLE_LOG = "scheduler-lifecycle.log"
STARTUP = "starting"
TASK_NAME = "SecureContainerSandbox_R2Sync"
_CACHED_START_TOKEN: str | None = None
_IDENTITY_CACHE: dict[tuple, bool] = {}


def _current_process_start_token() -> str:
    """Cache this process start token; Win32_Process queries are expensive."""
    global _CACHED_START_TOKEN
    if _CACHED_START_TOKEN is None:
        _CACHED_START_TOKEN = process_start_token(os.getpid())
    return _CACHED_START_TOKEN


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _iso_in(seconds):
    return (datetime.now(timezone.utc)
            + timedelta(seconds=seconds)).isoformat()


def _age_seconds(timestamp):
    if not timestamp:
        return None
    try:
        parsed = datetime.fromisoformat(str(timestamp))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return max(0.0, (datetime.now(timezone.utc) - parsed).total_seconds())


def _atomic_write(path, payload):
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(temporary, path)
    except OSError:
        # A status-file write must never kill synchronization.
        pass


def _read_state(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _safe_log_value(value):
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    text = str(value)
    return _safe_message(text)[:500]


def _log_event(state_dir, event, **fields):
    """Append one timestamped, credential-free lifecycle JSON line."""
    try:
        record = {
            "timestamp": _utc_now(),
            "event": event,
            "pid": os.getpid(),
        }
        record.update({key: _safe_log_value(value)
                       for key, value in fields.items()})
        path = Path(state_dir) / LIFECYCLE_LOG
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, sort_keys=True, default=str) + "\n"
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
    except OSError:
        pass


def _external_stop_requested(state_dir, stop_event=None):
    try:
        requested = (Path(state_dir) / STOP_FILE).exists()
    except OSError:
        requested = False
    if requested and stop_event is not None:
        try:
            stop_event.set()
        except Exception:  # noqa: BLE001
            pass
    return requested


def _remove(path):
    try:
        Path(path).unlink()
    except OSError:
        pass


def _set_ledger(ledger, name, value):
    try:
        ledger.set_state(name, value)
    except Exception:  # noqa: BLE001
        return


def _heartbeat(state_dir, **updates):
    path = Path(state_dir) / STATE_FILE
    payload = _read_state(path)
    payload.update(updates)
    payload["pid"] = os.getpid()
    payload["updated_at"] = _utc_now()
    payload["process_start_token"] = _current_process_start_token()
    _atomic_write(path, payload)
    return payload


def _safe_interval(value, default=60):
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    return max(5, number)


def task_query():
    """Query the Windows Task Scheduler entry without changing state."""
    if os.name != "nt":
        return {"exists": False, "supported": False, "state": "unavailable"}
    try:
        completed = subprocess.run(
            ["schtasks", "/query", "/tn", TASK_NAME, "/fo", "CSV", "/v",
             "/nh"], capture_output=True, text=True, timeout=15, check=False,
            stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return {"exists": False, "supported": True, "state": "unknown"}
    if completed.returncode != 0:
        return {"exists": False, "supported": True, "state": "absent"}
    row = None
    try:
        row = next(csv.reader(io.StringIO(completed.stdout or "")), None)
    except (csv.Error, StopIteration):
        row = None
    if not row or len(row) < 6:
        return {"exists": True, "supported": True, "state": "unknown"}
    # /v /nh CSV columns: HostName, TaskName, Next Run Time, Status,
    # Login Mode, Last Run Time, Last Result, Author, ...
    return {
        "exists": True,
        "supported": True,
        "task_name": (row[1] or TASK_NAME).strip(),
        "next_run_at": (row[2] or "").strip(),
        "state": (row[3] or "").strip() or "unknown",
        "login_mode": (row[4] or "").strip(),
        "last_run_at": (row[5] or "").strip(),
        "last_result": (row[6] or "").strip(),
    }


def mark_stopped(reason="operator_stop", config=None):
    """Persist a stopped heartbeat after an operator stop request."""
    config = config or load_config()
    state_dir = Path(config.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    ledger = None
    try:
        ledger = Ledger(state_dir / "r2-ledger.sqlite3")
    except Exception:  # noqa: BLE001
        ledger = None
    _set_ledger(ledger, "scheduler_stopped_at", _utc_now())
    _set_ledger(ledger, "scheduler_stop_reason", reason)
    _heartbeat(state_dir, state="stopped", next_run_at="",
               stopped_at=_utc_now(), shutdown_reason=reason,
               last_exit_code=0)
    remove_pid(state_dir / PID_FILE)
    _remove(state_dir / STOP_FILE)
    _log_event(state_dir, "scheduler_stopped", reason=reason)
    return 0


def run_task_tick(config=None, interval=None):
    """One Task Scheduler tick: verify liveness, run at most one cycle."""
    try:
        config = config or load_config()
    except Exception:  # noqa: BLE001
        return 1
    state_dir = Path(config.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    interval = _safe_interval(interval or config.interval_seconds,
                              config.interval_seconds)
    stop_event = threading.Event()
    if _external_stop_requested(state_dir, stop_event):
        _log_event(state_dir, "task_stop_requested")
        return 0

    lock = FileLock(state_dir / LOCK_FILE)
    if not lock.acquire():
        _log_event(state_dir, "task_tick_skipped_busy")
        return 0

    previous = _read_state(state_dir / STATE_FILE)
    tick_count = int(previous.get("tick_count", 0) or 0) + 1
    write_pid(state_dir / PID_FILE, os.getpid())
    _heartbeat(state_dir, state=STARTUP, scheduler_mode="task",
               interval_seconds=interval, tick_count=tick_count,
               shutdown_reason="", last_exit_code=None)
    _log_event(state_dir, "task_tick_start", tick_count=tick_count,
               interval_seconds=interval)
    ledger = None
    try:
        ledger = Ledger(state_dir / "r2-ledger.sqlite3")
    except Exception:  # noqa: BLE001
        ledger = None

    try:
        cycle_started = time.time()
        _log_event(state_dir, "sync_cycle_start", tick_count=tick_count)
        current = load_config()
        result = run_sync(config=current, mode="full",
                          stop_event=stop_event)
        last_error = (result.get("errors") or [""])[-1]
        _set_ledger(ledger, "scheduler_last_cycle", _utc_now())
        _set_ledger(ledger, "scheduler_last_state", result.get("state", ""))
        _set_ledger(ledger, "scheduler_last_uploaded",
                    result.get("uploaded", 0))
        _set_ledger(ledger, "scheduler_last_failed",
                    result.get("failed", 0))
        _set_ledger(ledger, "last_error", last_error)
        _heartbeat(
            state_dir, state="running", scheduler_mode="task",
            interval_seconds=interval, tick_count=tick_count,
            last_cycle_at=_utc_now(), last_state=result.get("state", ""),
            last_uploaded=result.get("uploaded", 0),
            last_skipped=result.get("skipped", 0),
            last_failed=result.get("failed", 0), last_error=last_error,
            next_run_at=_iso_in(max(1, int(cycle_started + interval
                                          - time.time()))),
            shutdown_reason="", last_exit_code=0)
        _log_event(state_dir, "sync_cycle_finished",
                   tick_count=tick_count, state=result.get("state", ""),
                   ok=bool(result.get("ok")),
                   uploaded=result.get("uploaded", 0),
                   skipped=result.get("skipped", 0),
                   failed=result.get("failed", 0), error=last_error,
                   duration_ms=result.get("duration_ms", 0))
        return 0 if result.get("ok") else 1
    except Exception as exc:  # noqa: BLE001
        detail = _safe_message(exc)
        _log_event(state_dir, "task_tick_unexpected_exception",
                   tick_count=tick_count, error=type(exc).__name__,
                   detail=detail)
        _heartbeat(state_dir, state="running", scheduler_mode="task",
                   last_state="error", last_error=detail,
                   next_run_at=_iso_in(interval), last_exit_code=1)
        return 1
    finally:
        remove_pid(state_dir / PID_FILE)
        try:
            lock.release()
        except OSError:
            pass
        _log_event(state_dir, "task_tick_finished", tick_count=tick_count)


def run(interval=None, once=False, stop_event=None, config=None):
    """Run scheduler until stopped. Returns process exit code.

    ``scheduler.stop`` or SIGINT/SIGTERM/SIGBREAK finish the current cycle,
    persist ``stopped``, remove PID/stop files, release the lock, restore
    handlers, and exit 0. Unexpected exceptions are logged, recorded, and
    result in exit 1 without leaving stale PID or lock state.
    """
    try:
        config = config or load_config()
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "state": "error",
                          "detail": _safe_message(exc)}))
        return 1

    state_dir = Path(config.state_dir)
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        print(json.dumps({"ok": False, "state": "error",
                          "detail": "state directory unavailable"}))
        return 1

    if once:
        try:
            result = run_sync(config=config, mode="full",
                              stop_event=stop_event)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result.get("ok") or result.get("state") in (
                "disabled", "unconfigured", "offline") else 1
        except Exception as exc:  # noqa: BLE001
            _log_event(state_dir, "once_unexpected_exception",
                       error=type(exc).__name__, detail=_safe_message(exc))
            print(json.dumps({"ok": False, "state": "error",
                              "detail": _safe_message(exc)}))
            return 1

    scheduler_stop = stop_event if stop_event is not None else threading.Event()
    lock = FileLock(state_dir / LOCK_FILE)
    acquired = False
    previous = {}
    stopping = {"flag": False, "reason": ""}
    started_at = _utc_now()
    interval = _safe_interval(interval or config.interval_seconds,
                              config.interval_seconds)
    ledger = None

    _log_event(state_dir, "scheduler_starting",
               interval_seconds=interval, once=False)

    if not lock.acquire():
        _log_event(state_dir, "scheduler_already_running",
                   pid=read_pid(state_dir / PID_FILE))
        print(json.dumps({"ok": False, "state": "already_running",
                          "detail": "another scheduler holds the lock"}))
        return 3

    acquired = True
    try:
        # Clear stale stop requests and global stop flag from a previous run.
        _remove(state_dir / STOP_FILE)
        scheduler_stop.clear()
        try:
            clear_stop()
        except Exception:  # noqa: BLE001
            pass

        try:
            ledger = Ledger(state_dir / "r2-ledger.sqlite3")
        except Exception as exc:  # noqa: BLE001
            _log_event(state_dir, "ledger_open_failed",
                       error=type(exc).__name__, detail=_safe_message(exc))

        write_pid(state_dir / PID_FILE, os.getpid())
        _heartbeat(state_dir, state=STARTUP, interval_seconds=interval,
                   started_at=started_at, next_run_at=_iso_in(0),
                   last_state="idle", last_error="",
                   shutdown_reason="", last_exit_code=None,
                   pid=os.getpid(),
                   process_start_token=_current_process_start_token())
        _set_ledger(ledger, "last_state", "idle")
        _set_ledger(ledger, "scheduler_started_at", started_at)
        _log_event(state_dir, "scheduler_started",
                   interval_seconds=interval,
                   process_start_token=_current_process_start_token())

        def _handle_signal(signum, _frame):
            name = "SIGUNKNOWN"
            for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGHUP"):
                sig = getattr(signal, sig_name, None)
                if sig is not None and int(signum) == int(sig):
                    name = sig_name
                    break
            stopping["flag"] = True
            stopping["reason"] = name.lower()
            scheduler_stop.set()
            _log_event(state_dir, "shutdown_signal", signal=name)

        for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            sig = getattr(signal, sig_name, None)
            if sig is None:
                continue
            try:
                previous[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_signal)
            except (OSError, ValueError):
                pass
        # On POSIX, terminal closure sends SIGHUP. Ignore it so a detached
        # host scheduler survives closing the launching terminal.
        sighup = getattr(signal, "SIGHUP", None)
        if sighup is not None:
            try:
                previous[sighup] = signal.getsignal(sighup)
                signal.signal(sighup, signal.SIG_IGN)
            except (OSError, ValueError):
                pass

        while not stopping["flag"] and not scheduler_stop.is_set():
            if _external_stop_requested(state_dir, scheduler_stop):
                stopping["flag"] = True
                stopping["reason"] = "stop_file"
                _log_event(state_dir, "stop_file_requested")
                break

            cycle_started = time.time()
            _log_event(state_dir, "sync_cycle_start")
            _heartbeat(state_dir, state="running",
                       interval_seconds=interval,
                       next_run_at=_iso_in(interval))
            try:
                current = load_config()
                result = run_sync(config=current, mode="full",
                                  stop_event=scheduler_stop)
            except Exception as exc:  # noqa: BLE001
                result = {"ok": False, "state": "error",
                          "errors": [type(exc).__name__]}
                _log_event(state_dir, "sync_cycle_unexpected_exception",
                           error=type(exc).__name__,
                           detail=_safe_message(exc))
                _heartbeat(state_dir, state="running",
                           last_state="error",
                           last_error=_safe_message(exc),
                           next_run_at=_iso_in(interval))

            last_error = (result.get("errors") or [""])[-1]
            _set_ledger(ledger, "scheduler_last_cycle", _utc_now())
            _set_ledger(ledger, "scheduler_last_state",
                        result.get("state", ""))
            _set_ledger(ledger, "scheduler_last_uploaded",
                        result.get("uploaded", 0))
            _set_ledger(ledger, "scheduler_last_failed",
                        result.get("failed", 0))
            _set_ledger(ledger, "last_error", last_error)
            _heartbeat(
                state_dir, state="running", interval_seconds=interval,
                last_cycle_at=_utc_now(),
                last_state=result.get("state", ""),
                last_uploaded=result.get("uploaded", 0),
                last_skipped=result.get("skipped", 0),
                last_failed=result.get("failed", 0),
                last_error=last_error,
                next_run_at=_iso_in(interval),
            )
            _log_event(state_dir, "sync_cycle_finished",
                       state=result.get("state", ""),
                       ok=bool(result.get("ok")),
                       uploaded=result.get("uploaded", 0),
                       skipped=result.get("skipped", 0),
                       failed=result.get("failed", 0),
                       error=last_error,
                       duration_ms=result.get("duration_ms", 0))

            next_run = cycle_started + interval
            while time.time() < next_run:
                if stopping["flag"] or scheduler_stop.is_set():
                    break
                if _external_stop_requested(state_dir, scheduler_stop):
                    stopping["flag"] = True
                    stopping["reason"] = "stop_file"
                    _log_event(state_dir, "stop_file_requested")
                    break
                time.sleep(min(1.0, max(0.0, next_run - time.time())))

    except KeyboardInterrupt:
        stopping["flag"] = True
        stopping["reason"] = stopping["reason"] or "keyboard_interrupt"
        scheduler_stop.set()
        _log_event(state_dir, "shutdown_signal", signal="SIGINT")
    except Exception as exc:  # noqa: BLE001 - never leak tracebacks
        stopping["flag"] = True
        stopping["reason"] = "unexpected_exception"
        _log_event(state_dir, "unexpected_exception",
                   error=type(exc).__name__, detail=_safe_message(exc))
        _set_ledger(ledger, "last_state", "error")
        _set_ledger(ledger, "last_error", _safe_message(exc))
        _heartbeat(state_dir, state="error", last_state="error",
                   last_error=_safe_message(exc), next_run_at="",
                   shutdown_reason="unexpected_exception")
        # Clean up and report failure; re-raise nothing.
        exit_code = 1
    else:
        exit_code = 0
    finally:
        reason = stopping["reason"] or "stop_file_or_signal"
        if not stopping["flag"] and not scheduler_stop.is_set():
            reason = "requested"
        _set_ledger(ledger, "scheduler_stopped_at", _utc_now())
        _set_ledger(ledger, "scheduler_stop_reason", reason)
        _heartbeat(state_dir, state="stopped", next_run_at="",
                   stopped_at=_utc_now(), shutdown_reason=reason,
                   last_exit_code=locals().get("exit_code", 1))
        _remove(state_dir / PID_FILE)
        _remove(state_dir / STOP_FILE)
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler)
            except (OSError, ValueError):
                pass
        if acquired:
            try:
                lock.release()
            except OSError:
                pass
        _log_event(state_dir, "scheduler_stopped", reason=reason)

    return locals().get("exit_code", 1)


def status(config=None):
    """Return scheduler liveness, heartbeat freshness and safe metadata."""
    base = {
        "running": False, "pid": None, "state": "stopped",
        "interval_seconds": 60, "started_at": "", "updated_at": "",
        "last_cycle_at": "", "last_state": "", "last_uploaded": 0,
        "last_failed": 0, "last_error": "", "next_run_at": "",
        "lock_held": False, "pid_alive": False,
        "process_identity_verified": False, "process_start_token": "",
        "stale": True, "shutdown_reason": "", "last_exit_code": None,
        "lifecycle_log": LIFECYCLE_LOG, "scheduler_mode": "unknown",
        "tick_count": 0, "task": {"exists": False, "supported": False,
                                  "state": "unavailable"},
    }
    try:
        config = config or load_config()
    except Exception:  # noqa: BLE001
        base.update({"state": "error", "last_error": "config_error"})
        return base

    state_dir = Path(config.state_dir)
    heartbeat = _read_state(state_dir / STATE_FILE)
    interval = heartbeat.get("interval_seconds", config.interval_seconds)
    try:
        interval = max(5, int(interval))
    except (TypeError, ValueError):
        interval = config.interval_seconds
    updated_at = heartbeat.get("updated_at", "")
    age = _age_seconds(updated_at)
    stale_after = max(45.0, float(interval) * 2.0 + 15.0)
    stale = bool(age is None or age > stale_after)
    stop_requested = _external_stop_requested(state_dir)
    task = task_query()
    lock_held = is_locked(state_dir / LOCK_FILE)

    base.update({
        "interval_seconds": interval,
        "started_at": heartbeat.get("started_at", ""),
        "updated_at": updated_at,
        "last_cycle_at": heartbeat.get("last_cycle_at", ""),
        "last_state": heartbeat.get("last_state", ""),
        "last_uploaded": heartbeat.get("last_uploaded", 0),
        "last_failed": heartbeat.get("last_failed", 0),
        "last_error": heartbeat.get("last_error", ""),
        "lock_held": bool(lock_held),
        "stale": bool(stale),
        "shutdown_reason": heartbeat.get("shutdown_reason", ""),
        "last_exit_code": heartbeat.get("last_exit_code"),
        "tick_count": heartbeat.get("tick_count", 0),
        "task": task,
    })

    if task.get("exists") and task.get("supported"):
        # Windows Task Scheduler: liveness is derived from an enabled task
        # plus a fresh heartbeat, not from a short-lived tick PID.
        base["scheduler_mode"] = "windows_task"
        task_state = str(task.get("state", "")).lower()
        task_enabled = task_state in ("ready", "running", "queued")
        running = bool(task_enabled and not stale and not stop_requested)
        base["running"] = running
        base["state"] = ("running" if running else
                         "stale" if task_enabled else "stopped")
        base["next_run_at"] = (task.get("next_run_at", "")
                               or heartbeat.get("next_run_at", "")
                               if running else "")
        return base

    # POSIX/legacy detached-process mode.
    base["scheduler_mode"] = "detached_process"
    pid = heartbeat.get("pid")
    try:
        pid_int = int(pid) if pid else None
    except (TypeError, ValueError):
        pid_int = None
    pid_file = read_pid(state_dir / PID_FILE)
    candidate_pid = pid_file if pid_file is not None else pid_int
    if pid_file is not None and pid_int is not None and pid_file != pid_int:
        candidate_pid = pid_int
    start_token = heartbeat.get("process_start_token", "")
    try:
        from .locking import pid_alive
        pid_is_alive = pid_alive(candidate_pid)
        cache_key = (candidate_pid, start_token)
        if cache_key not in _IDENTITY_CACHE:
            _IDENTITY_CACHE[cache_key] = process_identity_matches(
                candidate_pid, SCHEDULER_MARKER, start_token or None)
        identity_verified = _IDENTITY_CACHE[cache_key]
    except Exception:  # noqa: BLE001
        pid_is_alive = False
        identity_verified = False
    running = bool(lock_held and pid_is_alive and candidate_pid is not None
                   and not stop_requested and not stale)
    base.update({
        "running": running,
        "state": "running" if running else ("stale" if lock_held else "stopped"),
        "pid": candidate_pid if running else None,
        "next_run_at": heartbeat.get("next_run_at", "") if running else "",
        "pid_alive": bool(pid_is_alive),
        "process_identity_verified": bool(identity_verified),
        "process_start_token": start_token if running else "",
    })
    return base


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m r2_archive.scheduler",
        description="Local host-side Cloudflare R2 evidence scheduler.")
    parser.add_argument("--once", action="store_true",
                        help="run one synchronization cycle and exit")
    parser.add_argument("--interval", type=int, default=None,
                        help="override configured interval in seconds")
    parser.add_argument("--status", action="store_true",
                        help="print scheduler status JSON and exit")
    parser.add_argument("--task-tick", action="store_true",
                        help="run one scheduled tick (Windows Task Scheduler)")
    parser.add_argument("--task-status", action="store_true",
                        help="print Task Scheduler registration state")
    parser.add_argument("--mark-stopped", action="store_true",
                        help="write a stopped heartbeat after operator stop")
    args = parser.parse_args(argv)

    try:
        config = load_config()
    except Exception:  # noqa: BLE001
        config = None
    if args.task_status:
        print(json.dumps(task_query(), indent=2, sort_keys=True))
        return 0
    if args.status:
        print(json.dumps(status(config), indent=2, sort_keys=True))
        return 0
    if args.mark_stopped:
        return mark_stopped(config=config)
    if args.task_tick:
        return run_task_tick(config=config, interval=args.interval)
    if config is None:
        print(json.dumps({"ok": False, "state": "error",
                          "detail": "configuration could not be loaded"}))
        return 1
    return run(interval=args.interval, once=args.once, config=config)


if __name__ == "__main__":
    raise SystemExit(main())
