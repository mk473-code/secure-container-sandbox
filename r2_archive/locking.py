"""Cross-platform advisory file locks and reliable PID/process helpers.

Used to guarantee only one synchronization worker and one scheduler run
per host. Windows uses ``msvcrt.locking`` on the first byte; POSIX uses
``fcntl.flock``. Advisory locks are released automatically on process exit
and are the real duplicate-instance guard; PID files are conveniences for
operators, not proof by themselves.

No function prints, returns, or logs credentials.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

if os.name == "nt":  # pragma: no cover - Windows-specific
    import msvcrt
else:  # pragma: no cover - POSIX-specific
    import fcntl

SCHEDULER_MARKER = "r2_archive.scheduler"


class FileLock:
    def __init__(self, path):
        self.path = Path(path)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        self._handle = None
        self.acquired = False

    def acquire(self):
        if self.acquired:
            return True
        handle = None
        try:
            handle = open(self.path, "a+b")
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(handle.fileno(),
                            fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
            return False
        self._handle = handle
        self.acquired = True
        return True

    def release(self):
        if not self.acquired or self._handle is None:
            return
        try:
            self._handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                self._handle.close()
            except OSError:
                pass
            self._handle = None
            self.acquired = False

    def __enter__(self):
        if not self.acquire():
            raise RuntimeError("lock_already_held")
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.release()
        return False


def is_locked(path):
    """Return True when another process currently holds the lock.

    If the lock cannot be probed, do not claim it is free.
    """
    lock = FileLock(path)
    try:
        if lock.acquire():
            lock.release()
            return False
        return True
    except OSError:
        return True
    finally:
        try:
            lock.release()
        except OSError:
            pass


def read_pid(path):
    try:
        return int(Path(path).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def write_pid(path, pid):
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(str(pid), encoding="utf-8")
        os.replace(temporary, path)
    except OSError:
        pass


def remove_pid(path):
    try:
        Path(path).unlink()
    except OSError:
        pass


def _safe_pid(pid):
    try:
        value = int(pid)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return value


def pid_alive(pid):
    """Best-effort liveness check that never signals a process."""
    pid = _safe_pid(pid)
    if pid is None:
        return False
    if os.name == "nt":
        # On Windows os.kill(pid, 0) can terminate in some shells; query
        # the kernel using a read-only handle instead.
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong()
                ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                return bool(ok) and exit_code.value == 259  # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _windows_property(pid, prop):
    pid = _safe_pid(pid)
    if pid is None or os.name != "nt":
        return ""
    shell = None
    for name in ("powershell", "pwsh"):
        try:
            import shutil
            if shutil.which(name):
                shell = name
                break
        except OSError:
            pass
    if shell is None:
        return ""
    script = (
        "(Get-CimInstance Win32_Process -Filter 'ProcessId={0}' "
        "| Select-Object -ExpandProperty {1})".format(pid, prop)
    )
    try:
        completed = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=5, check=False,
            stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if completed.returncode != 0:
        return ""
    return (completed.stdout or "").strip()


def process_command_line(pid):
    """Return command line for identity checks; never returns secrets."""
    pid = _safe_pid(pid)
    if pid is None:
        return ""
    if os.name == "nt":
        return _windows_property(pid, "CommandLine")
    try:
        raw = Path("/proc/{0}/cmdline".format(pid)).read_bytes()
        return raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    except OSError:
        try:
            completed = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True, text=True, timeout=5, check=False,
                stdin=subprocess.DEVNULL)
            return (completed.stdout or "").strip() if completed.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            return ""


def process_start_token(pid):
    """Return an OS start-time token to detect PID reuse."""
    pid = _safe_pid(pid)
    if pid is None:
        return ""
    if os.name == "nt":
        return _windows_property(pid, "CreationDate")
    try:
        stat = Path("/proc/{0}/stat".format(pid)).read_text(encoding="utf-8")
        rest = stat.rsplit(")", 1)[1].strip().split()
        return rest[19] if len(rest) > 19 else ""
    except (OSError, IndexError):
        return ""


def process_identity_matches(pid, marker=SCHEDULER_MARKER,
                             start_token=None):
    """True if PID is alive, has expected command line, no PID reuse."""
    pid = _safe_pid(pid)
    if pid is None or not pid_alive(pid):
        return False
    cmdline = process_command_line(pid)
    if marker and marker.lower() not in cmdline.lower():
        return False
    if start_token:
        current = process_start_token(pid)
        if current and current != start_token:
            return False
    return True
