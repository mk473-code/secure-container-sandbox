"""Investigation case lifecycle management and analyst notes (Layer C).

Incidents recorded by the response engine are immutable, hash-chained
audit records - they are never edited. Lifecycle state and analyst notes
live in a SEPARATE store (monitoring/cases/<fingerprint>.json), so the
audit chain stays intact while analysts track triage work.

States:  new -> triaged -> contained -> resolved -> closed
         (any state -> reopened, which returns to triaged on next set)

Every transition and note is appended with a UTC timestamp; nothing is
ever deleted. All operations are local file I/O - no network, no cluster.

CLI:
    python -m monitoring.case_lifecycle list
    python -m monitoring.case_lifecycle show <fingerprint>
    python -m monitoring.case_lifecycle set <fingerprint> <state> [--note TEXT]
    python -m monitoring.case_lifecycle note <fingerprint> <text>
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_CASES_DIR = Path(__file__).resolve().parent / "cases"

STATES = ("new", "triaged", "contained", "resolved", "closed")
# Allowed forward transitions; "reopened" is always allowed from any
# non-new state and behaves like triaged for further transitions.
TRANSITIONS = {
    "new": {"triaged", "contained"},
    "triaged": {"contained", "resolved", "reopened"},
    "contained": {"resolved", "reopened"},
    "resolved": {"closed", "reopened"},
    "closed": {"reopened"},
    "reopened": {"triaged", "contained"},
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _case_path(cases_dir: Path, fingerprint: str) -> Path:
    safe = "".join(c for c in fingerprint if c.isalnum() or c in "-_")
    if not safe:
        raise ValueError("fingerprint must contain alphanumeric characters")
    return cases_dir / f"{safe}.json"


def load_case(cases_dir: Path, fingerprint: str) -> dict[str, Any] | None:
    path = _case_path(cases_dir, fingerprint)
    if not path.exists():
        return None
    return json.loads(path.read_text())


def _save_case(cases_dir: Path, case: dict[str, Any]) -> None:
    cases_dir.mkdir(parents=True, exist_ok=True)
    path = _case_path(cases_dir, case["fingerprint"])
    path.write_text(json.dumps(case, indent=2) + "\n")


def get_or_create(cases_dir: Path, fingerprint: str) -> dict[str, Any]:
    case = load_case(cases_dir, fingerprint)
    if case is None:
        case = {
            "fingerprint": fingerprint,
            "status": "new",
            "created_at": _utc_now(),
            "history": [],
            "notes": [],
        }
    return case


def set_status(cases_dir: Path, fingerprint: str, new_status: str,
               note: str | None = None) -> dict[str, Any]:
    """Transition a case. Raises ValueError on an illegal transition."""
    if new_status not in STATES + ("reopened",):
        raise ValueError(
            f"unknown status {new_status!r}; valid: {', '.join(STATES)}, reopened")
    case = get_or_create(cases_dir, fingerprint)
    current = case["status"]
    if new_status == current:
        raise ValueError(f"case is already {current}")
    allowed = TRANSITIONS.get(current, set())
    if new_status not in allowed:
        raise ValueError(
            f"illegal transition {current} -> {new_status}; allowed: {sorted(allowed)}")
    case["history"].append({
        "from": current,
        "to": new_status,
        "at": _utc_now(),
        **({"note": note} if note else {}),
    })
    case["status"] = new_status
    _save_case(cases_dir, case)
    return case


def add_note(cases_dir: Path, fingerprint: str, text: str,
             author: str = "analyst") -> dict[str, Any]:
    """Append an analyst note. Notes are never edited or deleted."""
    if not text.strip():
        raise ValueError("note text must not be empty")
    case = get_or_create(cases_dir, fingerprint)
    case["notes"].append({
        "at": _utc_now(),
        "author": author,
        "text": text,
    })
    _save_case(cases_dir, case)
    return case


def list_cases(cases_dir: Path) -> list[dict[str, Any]]:
    if not cases_dir.exists():
        return []
    out = []
    for path in sorted(cases_dir.glob("*.json")):
        try:
            c = json.loads(path.read_text())
            out.append({
                "fingerprint": c.get("fingerprint"),
                "status": c.get("status"),
                "notes": len(c.get("notes", [])),
                "transitions": len(c.get("history", [])),
            })
        except (json.JSONDecodeError, OSError):
            continue
    return out


def attach_lifecycle(report: dict[str, Any], cases_dir: Path) -> dict[str, Any]:
    """Annotate an investigation report's cases with lifecycle state.

    The report dict is copied; the original is untouched. Cases without a
    lifecycle file get status "new" with zero notes - reported, not hidden.
    """
    import copy
    out = copy.deepcopy(report)
    for case in out.get("cases", []):
        fp = case.get("fingerprint")
        lc = load_case(cases_dir, fp) if fp else None
        case["lifecycle"] = {
            "status": lc["status"] if lc else "new",
            "notes": len(lc.get("notes", [])) if lc else 0,
            "transitions": len(lc.get("history", [])) if lc else 0,
        }
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases-dir", type=Path, default=DEFAULT_CASES_DIR)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    show = sub.add_parser("show")
    show.add_argument("fingerprint")
    setp = sub.add_parser("set")
    setp.add_argument("fingerprint")
    setp.add_argument("status")
    setp.add_argument("--note")
    notep = sub.add_parser("note")
    notep.add_argument("fingerprint")
    notep.add_argument("text")
    notep.add_argument("--author", default="analyst")
    args = parser.parse_args(argv)

    if args.cmd == "list":
        for c in list_cases(args.cases_dir):
            print(f"{c['fingerprint']}  {c['status']}  "
                  f"notes={c['notes']} transitions={c['transitions']}")
        return 0
    if args.cmd == "show":
        case = load_case(args.cases_dir, args.fingerprint)
        if not case:
            print(f"no case file for {args.fingerprint}", file=sys.stderr)
            return 1
        print(json.dumps(case, indent=2))
        return 0
    if args.cmd == "set":
        try:
            case = set_status(args.cases_dir, args.fingerprint,
                              args.status, note=args.note)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"{case['fingerprint']} -> {case['status']}")
        return 0
    if args.cmd == "note":
        try:
            add_note(args.cases_dir, args.fingerprint, args.text,
                     author=args.author)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"note added to {args.fingerprint}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
