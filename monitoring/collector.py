"""Continuous collector: Falco event stream -> detector -> response engine.

This is the running wiring of the runtime pipeline. One process reads
Falco JSON-lines events (stdin or a followed command), the real detector
classifies each event and appends alerts to the alert log, and every
fresh alert is handed to the real response engine, which records
hash-chained incident records.

Laptop wiring (Kind cluster, Falco installed via monitoring/falco-values.yaml):

    python -m monitoring.collector --follow \
        --source-cmd "kubectl logs -n monitoring -l app.kubernetes.io/name=falco -f --since=1s"

or a one-shot pipe from a Falco JSON output file / named pipe:

    kubectl logs -n monitoring -l app.kubernetes.io/name=falco | \
        python -m monitoring.collector

Robustness behaviour:

- Reconnect: ``--follow`` re-runs the source command whenever the stream
  ends or fails, with exponential backoff between attempts.
- Watermark: the timestamp of the last processed event is persisted, so
  a restarted collector (or a source that replays history, such as
  ``kubectl logs`` without ``--since``) never re-alerts or re-responds
  to events it already consumed.
- Errors: malformed lines are counted and surfaced on stderr
  (rate-limited); a failing source command is reported with its exit
  status before the reconnect wait.

``--dry-run`` plans every response without touching the cluster;
incidents are still recorded, so the whole flow can be rehearsed safely
end to end.
"""

from __future__ import annotations

import argparse
from collections import deque
import json
import os
import queue
import shlex
import signal
import subprocess
import sys
import time
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
_MONITORING = Path(__file__).resolve().parent
if str(_MONITORING) not in sys.path:
    sys.path.insert(0, str(_MONITORING))

import detector  # noqa: E402
import response  # noqa: E402
from monitoring import notifier  # noqa: E402

DEFAULT_SOURCE_CMD = ("kubectl logs -n monitoring "
                      "-l app.kubernetes.io/name=falco -f --since=1s")
DEFAULT_BACKOFF_INITIAL_SECONDS = 1.0
DEFAULT_BACKOFF_MAX_SECONDS = 60.0
SOURCE_CONFIG_ERROR = 78


class SourceConfigurationError(RuntimeError):
    """Source exited with EX_CONFIG: retrying cannot repair its setup."""



def default_watermark_path(alert_log: Path) -> Path:
    return Path(alert_log).with_name("collector-watermark.txt")


def default_heartbeat_path(alert_log: Path) -> Path:
    return Path(alert_log).with_name("collector-heartbeat.json")


def write_heartbeat(path, *, last_event_time=None, dry_run=False,
                    respond=True, source_state="consuming",
                    source_error=None, collection_configured=False) -> None:
    """Atomically write liveness evidence for the alert feed.

    The dashboard API treats a FRESH heartbeat - not alert timestamps -
    as one input to feed health. It only reports a live feed when the
    heartbeat ALSO says the source is consuming (not reconnecting or
    ended) and the collection path was explicitly configured
    (``collection_configured``) - an ad-hoc stdin pipe or a failing
    source never masquerades as a connected Falco feed.
    """
    from datetime import datetime, timezone
    path = Path(path)
    payload = {
        "source": "falco_stream",
        "updated": datetime.now(timezone.utc).isoformat(),
        "last_event_time": last_event_time,
        "dry_run": bool(dry_run),
        "respond": bool(respond),
        "pid": os.getpid(),
        "source_state": source_state,
        "source_error": source_error,
        "collection_configured": bool(collection_configured),
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_watermark(path) -> str | None:
    """Return the persisted last-processed event time (ISO), or None."""
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return None
    return text or None


def save_watermark(path, event_time_iso: str) -> None:
    """Atomically persist the last-processed event time."""
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(event_time_iso + "\n", encoding="utf-8")
    os.replace(tmp, path)


def collect(stream, alert_log=detector.DEFAULT_ALERT_LOG,
            incident_log=response.DEFAULT_INCIDENT_LOG, *, dry_run=False,
            respond=True, on_incident=None, watermark_path=None,
            heartbeat_path=None, collection_configured=False,
            end_heartbeat=True, on_error=None, should_stop=None,
            config=None) -> dict:
    """Consume a Falco event stream continuously.

    Every sandbox alert is logged; every FRESH alert also goes through
    the response engine (whose own freshness, scope, policy and duplicate
    gates still apply).

    When ``watermark_path`` is given, events at or before the persisted
    watermark are skipped as replays (never alerted, never answered) and
    the watermark is advanced as newer events are processed. Malformed
    lines are counted in ``parse_errors`` and reported via ``on_error``.
    ``should_stop`` (callable) ends the loop early for graceful shutdown.
    Returns counters describing what the stream did.
    """
    alert_log = Path(alert_log)
    incident_log = Path(incident_log)
    seen = detector._load_recent_fingerprints(alert_log)
    stats = {"events": 0, "ignored_events": 0, "parse_errors": 0,
             "replayed_events": 0, "alerts": 0, "stale_alerts": 0,
             "duplicate_alerts": 0, "responses": 0, "incidents": 0,
             "notifications": 0}
    watermark = load_watermark(watermark_path) if watermark_path else None
    watermark_dt = (detector._parse_event_time(watermark)
                    if watermark else None)
    last_heartbeat = 0.0
    last_event_iso = None
    if heartbeat_path:
        write_heartbeat(heartbeat_path, dry_run=dry_run, respond=respond,
                        collection_configured=collection_configured)
    for line in stream:
        if should_stop is not None and should_stop():
            break
        stats["events"] += 1
        event = detector.parse_falco_event(line)
        if event is None:
            stats["parse_errors"] += 1
            stats["ignored_events"] += 1
            if on_error is not None:
                on_error("unparseable line", line)
            continue
        event_dt = detector._parse_event_time(event.get("time"))
        # Strictly-older-than-watermark means replay. Events AT the
        # watermark time are re-evaluated, because distinct events can
        # share one timestamp; exact duplicates are then caught by the
        # detector fingerprint and the response engine's duplicate gate.
        if watermark_dt is not None and event_dt is not None \
                and event_dt < watermark_dt:
            stats["replayed_events"] += 1
            continue
        try:
            alert = detector.classify_event(event, config=config)
        except (TypeError, AttributeError, ValueError, KeyError) as exc:
            # A structurally odd event must never stop the collector.
            stats["parse_errors"] += 1
            stats["ignored_events"] += 1
            if on_error is not None:
                on_error("unclassifiable event: " + type(exc).__name__, line)
            continue
        if alert is not None:
            # Provenance: an origin the input already carries (e.g.
            # attack-lab content replayed through the pipe) is retained;
            # only genuinely untagged Falco output is stamped "falco".
            # Feed health is gated separately by the heartbeat's
            # collection_configured flag.
            alert["origin"] = event.get("origin") or "falco"
        if alert is None:
            stats["ignored_events"] += 1
        else:
            written = detector.write_alert(alert, alert_log, seen=seen)
            if not written:
                stats["duplicate_alerts"] += 1
            else:
                stats["alerts"] += 1
            if not alert.get("fresh"):
                stats["stale_alerts"] += 1
            if respond and alert.get("fresh"):
                _code, incident = response.execute_response(
                    alert, dry_run=dry_run, incident_log=incident_log,
                    config=config)
                stats["responses"] += 1
                stats["incidents"] += 1
                delivered = notifier.notify(incident)
                if delivered["delivered"]:
                    stats["notifications"] += 1
                if on_incident is not None:
                    on_incident(incident)
        # Watermark advances only after this event's full processing
        # (log + response) succeeded. An exception above (e.g. a
        # transient response failure) skips this, so a retry reprocesses
        # the event instead of silently dropping it.
        if event_dt is not None:
            last_event_iso = event_dt.isoformat()
        if watermark_path and event_dt is not None \
                and (watermark_dt is None or event_dt > watermark_dt):
            watermark_dt = event_dt
            save_watermark(watermark_path, event_dt.isoformat())
        if heartbeat_path:
            now_mono = time.monotonic()
            if now_mono - last_heartbeat >= 5.0:
                write_heartbeat(heartbeat_path,
                                last_event_time=last_event_iso,
                                dry_run=dry_run, respond=respond,
                                collection_configured=
                                collection_configured)
                last_heartbeat = now_mono
    if heartbeat_path and end_heartbeat:
        write_heartbeat(heartbeat_path, last_event_time=last_event_iso,
                        dry_run=dry_run, respond=respond,
                        source_state="ended",
                        collection_configured=collection_configured)
    return stats


def follow(stream_factory, *, max_reconnects=0,
           backoff_initial=DEFAULT_BACKOFF_INITIAL_SECONDS,
           backoff_max=DEFAULT_BACKOFF_MAX_SECONDS,
           sleep=time.sleep, on_reconnect=None, should_stop=None,
           **collect_kwargs) -> dict:
    """Run collect() against a reconnectable stream factory.

    ``stream_factory()`` must return a fresh iterable of event lines on
    each call. Whenever a stream ends or raises, the collector waits with
    exponential backoff and reconnects, until ``max_reconnects`` is
    reached (0 = reconnect forever) or ``should_stop()`` is true.
    Backoff resets after a stream that delivered at least one event.
    Combined counters include a ``reconnects`` total.
    """
    combined = {"events": 0, "ignored_events": 0, "parse_errors": 0,
                "replayed_events": 0, "alerts": 0, "stale_alerts": 0,
                "duplicate_alerts": 0, "responses": 0, "incidents": 0,
                "notifications": 0, "reconnects": 0}
    heartbeat_path = collect_kwargs.get("heartbeat_path")
    collect_kwargs = dict(collect_kwargs, end_heartbeat=False)
    backoff = backoff_initial
    last_error = None
    while True:
        try:
            stats = collect(stream_factory(), should_stop=should_stop,
                            **collect_kwargs)
        except SourceConfigurationError as exc:
            if heartbeat_path:
                write_heartbeat(
                    heartbeat_path, source_state="failed",
                    source_error=str(exc),
                    collection_configured=collect_kwargs.get(
                        "collection_configured", False))
            raise
        except Exception as exc:  # stream/source failed mid-run
            last_error = str(exc)
            if on_reconnect is not None:
                on_reconnect(f"stream error: {exc}")
            stats = None
        if stats is not None:
            for key, value in stats.items():
                combined[key] = combined.get(key, 0) + value
            if stats["events"] > 0:
                backoff = backoff_initial
        if should_stop is not None and should_stop():
            break
        if max_reconnects and combined["reconnects"] >= max_reconnects:
            break
        if heartbeat_path:
            # Honest liveness while down: consuming=false, error exposed.
            write_heartbeat(
                heartbeat_path, source_state="reconnecting",
                source_error=last_error or "stream ended",
                collection_configured=collect_kwargs.get(
                    "collection_configured", False))
            last_error = None
        if on_reconnect is not None:
            on_reconnect(f"reconnecting in {backoff:.0f}s")
        sleep(backoff)
        backoff = min(backoff * 2, backoff_max)
        combined["reconnects"] += 1
    if heartbeat_path:
        write_heartbeat(
            heartbeat_path, source_state="ended",
            source_error=last_error,
            collection_configured=collect_kwargs.get(
                "collection_configured", False))
    return combined


def _checked_lines(proc, should_stop=None):
    """Drain source stderr concurrently, retaining only its last 16 KiB.

    Waiting for stdout EOF before reading stderr deadlocks when a noisy
    source fills its stderr pipe. Diagnostics are forwarded immediately
    in bounded chunks; the tail is also included in an exit error.
    """
    assert proc.stdout is not None
    stderr_tail = deque(maxlen=16384)

    def drain_stderr():
        if proc.stderr is None:
            return
        chunk = []
        while True:
            char = proc.stderr.read(1)
            if not char:
                break
            stderr_tail.append(char)
            chunk.append(char)
            if char == "\n" or len(chunk) >= 1024:
                print("[source] " + "".join(chunk).rstrip("\n"),
                      file=sys.stderr, flush=True)
                chunk = []
        if chunk:
            print("[source] " + "".join(chunk), file=sys.stderr, flush=True)

    lines = queue.Queue(maxsize=256)
    finished = object()
    closing = threading.Event()

    def read_stdout():
        def enqueue(value):
            while not closing.is_set():
                try:
                    lines.put(value, timeout=0.2)
                    return
                except queue.Full:
                    pass
        try:
            for line in proc.stdout:
                if closing.is_set():
                    break
                enqueue(line)
        finally:
            enqueue(finished)

    reader = threading.Thread(target=drain_stderr, daemon=True)
    stdout_reader = threading.Thread(target=read_stdout, daemon=True)
    reader.start()
    stdout_reader.start()
    try:
        while True:
            if should_stop is not None and should_stop():
                return
            try:
                line = lines.get(timeout=0.2)
            except queue.Empty:
                continue
            if line is finished:
                break
            yield line
        rc = proc.wait()
        reader.join(timeout=2)
        if rc != 0 and not (should_stop is not None and should_stop()):
            err = "".join(stderr_tail).strip()
            error_type = (SourceConfigurationError if rc == SOURCE_CONFIG_ERROR
                          else RuntimeError)
            raise error_type(
                f"source exited with code {rc}: {err or 'no stderr'}")
    finally:
        closing.set()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        reader.join(timeout=2)
        stdout_reader.join(timeout=2)
        proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()


def _popen_stream(cmd: str, should_stop=None):
    """Return (line iterable, process) for a command (no shell)."""
    proc = subprocess.Popen(shlex.split(cmd), stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    return _checked_lines(proc, should_stop), proc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Continuous Falco -> detector -> response collector.")
    parser.add_argument("--alert-log", type=Path,
                        default=detector.DEFAULT_ALERT_LOG)
    parser.add_argument("--incident-log", type=Path,
                        default=response.DEFAULT_INCIDENT_LOG)
    parser.add_argument("--heartbeat", type=Path, default=None,
                        help="Heartbeat file proving a live collector "
                             "(default: collector-heartbeat.json beside "
                             "the alert log).")
    parser.add_argument("--watermark", type=Path, default=None,
                        help="Watermark file for replay-safe restarts "
                             "(default: collector-watermark.txt beside "
                             "the alert log).")
    parser.add_argument("--follow", action="store_true",
                        help="Reconnect to --source-cmd forever (with "
                             "backoff) instead of reading stdin once.")
    parser.add_argument("--source-cmd", default=DEFAULT_SOURCE_CMD,
                        help="Command producing Falco JSON-lines on "
                             "stdout (used with --follow).")
    parser.add_argument("--max-reconnects", type=int, default=0,
                        help="Stop after this many reconnects "
                             "(0 = forever).")
    parser.add_argument("--workload-config", type=Path, default=None,
                        help="Multi-workload config JSON (absent = the "
                             "historical single-workload behavior).")
    parser.add_argument("--dry-run", action="store_true",
                        help="Plan responses without executing kubectl; "
                             "incidents are still recorded.")
    parser.add_argument("--no-respond", action="store_true",
                        help="Detect and log only; never invoke the "
                             "response engine.")
    args = parser.parse_args(argv)

    watermark_path = args.watermark or default_watermark_path(
        args.alert_log)
    heartbeat_path = args.heartbeat or default_heartbeat_path(
        args.alert_log)

    stopped = {"flag": False}

    def _stop(_signum=None, _frame=None):
        stopped["flag"] = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    error_count = {"n": 0}

    def note_error(msg, line=""):
        error_count["n"] += 1
        n = error_count["n"]
        if n <= 5 or n % 100 == 0:
            print(f"[collector] error #{n}: {msg}: "
                  f"{str(line).strip()[:160]}", file=sys.stderr)

    def note(incident):
        print(f"[collector] {incident['event_rule']} -> "
              f"{incident['result']}", file=sys.stderr)

    def note_reconnect(msg):
        print(f"[collector] {msg}", file=sys.stderr)

    # Only --follow (an explicitly configured source command) counts as
    # a configured Falco collection path; a one-shot stdin pipe does not.
    config = None
    if args.workload_config:
        from monitoring import workload_config
        config = workload_config.load_config(args.workload_config)
    kwargs = dict(dry_run=args.dry_run, respond=not args.no_respond,
                  config=config,
                  on_incident=note, watermark_path=watermark_path,
                  heartbeat_path=heartbeat_path,
                  collection_configured=args.follow,
                  on_error=note_error, should_stop=lambda: stopped["flag"])
    if args.follow:
        def factory():
            out, _proc = _popen_stream(args.source_cmd,
                                       lambda: stopped["flag"])
            return out

        try:
            stats = follow(factory, alert_log=args.alert_log,
                           incident_log=args.incident_log,
                           max_reconnects=args.max_reconnects,
                           on_reconnect=note_reconnect, **kwargs)
        except SourceConfigurationError as exc:
            print(f"[collector] source configuration error (not retrying): "
                  f"{exc}", file=sys.stderr)
            return SOURCE_CONFIG_ERROR
    else:
        stats = collect(sys.stdin, args.alert_log, args.incident_log,
                        **kwargs)
    print(f"[collector] stream ended: {stats['alerts']} alert(s), "
          f"{stats['responses']} response(s), "
          f"{stats['replayed_events']} replayed event(s) skipped, "
          f"{stats['parse_errors']} parse error(s), "
          f"{stats['ignored_events']} ignored event(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
