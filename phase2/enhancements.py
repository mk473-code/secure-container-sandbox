"""Lightweight, evidence-driven Phase 2 security enhancements.

This module adds read-only security analytics on top of evidence the project
already produces.  It does not modify the application, monitoring, security,
or website modules, and it never performs network operations.

Design rules
------------
* Every number is derived from a real file (or from a real SQLite ledger).
* Missing, corrupt, or unreadable evidence is reported as ``unknown`` /
  ``unavailable``.  It is never silently treated as "safe" or as zero risk.
* Evidence reads are bounded: JSON and JSON-lines files have size, line, and
  field limits, and malformed lines are counted and reported.
* Results are deterministic for a given evidence snapshot; only the
  ``generated_at`` / ``checked_at`` fields depend on the wall clock.
* Sensitive values (tokens, secrets, absolute paths, e-mail addresses) are
  redacted from everything this module returns.

State (file-integrity baseline only) is written to
``monitoring/phase2/fim-baseline.json`` unless ``SCS_PHASE2_STATE_DIR`` points
somewhere else.  That path is currently *not* in ``.gitignore``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# Evidence locations (repository-relative; never printed as absolute paths)
# ---------------------------------------------------------------------------
VULN_REPORT = "security/reports/vulnerability-report.json"
VULN_REPORT_CANDIDATES = (
    "security/vulnerability-report-sandbox-rc4.json",
    "security/vulnerability-report-management-rc8.json",
    "security/vulnerability-report-management-rc7.json",
    "security/vulnerability-report-management-rc5.json",
    "security/reports/vulnerability-report.json",
)
DEPENDENCY_REPORT = "security/reports/dependency-scan.json"
SECRET_REPORT = "security/reports/secret-scan.json"
SBOM_REPORT = "security/reports/sbom.json"
K8S_POLICY_REPORT = "security/reports/k8s-policy-validation.json"


def _resolve_vuln_report(root: Path) -> tuple[Path, str]:
    for rel in VULN_REPORT_CANDIDATES:
        path = root / rel
        if path.exists():
            return path, rel
    return root / VULN_REPORT, VULN_REPORT
ALERT_LOG = "monitoring/alerts/alert-log.jsonl"
INCIDENT_LOG = "monitoring/incidents/incident-log.jsonl"
ANALYSIS_LOG = "monitoring/analysis/analysis-log.jsonl"
AUDIT_LOG = "monitoring/audit/audit-log.jsonl"
FALCO_RULES = "monitoring/falco-rules/sandbox-rules.yaml"
SCHEDULER_STATE = "monitoring/r2/scheduler.json"
R2_LEDGER = "monitoring/r2/r2-ledger.sqlite3"
K8S_DIR = "k8s"
BACKUP_DIR = "security/backups"

DEFAULT_STATE_REL = Path("monitoring") / "phase2"
FIM_BASENAME = "fim-baseline.json"

# Small, explicit allow-list.  No caller-supplied path can widen it.
DEFAULT_FIM_PATTERNS = (
    "app/*.py",
    "phase2/*.py",
    "security/gate.py",
    "monitoring/detector.py",
    "website/index.html",
    "website-phase2/index.html",
    "website-phase2/script.js",
)

MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_JSONL_BYTES = 512 * 1024
MAX_JSONL_LINES = 500
MAX_LINE_BYTES = 64 * 1024
MAX_TEXT_BYTES = 256 * 1024
MAX_HASH_BYTES = 8 * 1024 * 1024
MAX_TEXT_LEN = 240
MAX_ITEMS = 100

SEVERITY_ORDER = ("DEBUG", "INFO", "NOTICE", "MEDIUM", "WARNING", "ERROR", "CRITICAL")
SEVERITY_PCT = {
    "CRITICAL": 100, "ERROR": 90, "HIGH": 75, "WARNING": 50,
    "MEDIUM": 50, "NOTICE": 20, "INFO": 10, "INFORMATIONAL": 10,
    "DEBUG": 5, "UNKNOWN": 0, "NONE": 0, "": 0,
}
RESPONSE_RISK = {
    "none": 0, "observed_only": 10, "no_action_required": 15,
    "skipped_out_of_scope": 20, "dry_run_planned": 60,
    "response_complete": 60, "response_failed": 100,
}

BENCHMARK_CLAIM = "CIS Kubernetes Benchmark v1.9 subset (not certified)"

# Local check IDs: these are *not* official CIS control numbers.
CIS_CHECKS: dict[str, dict[str, str]] = {
    "run_as_non_root": {
        "id": "P2-CIS-001", "title": "Containers run as a non-root user",
        "remediation": "Set pod securityContext.runAsNonRoot=true.",
        "needle": "runAsNonRoot: true",
    },
    "run_as_user": {
        "id": "P2-CIS-002", "title": "Non-root UID is explicit",
        "remediation": "Set pod securityContext.runAsUser to a UID >= 1000 or an image-specific non-root UID.",
        "needle": "runAsUser:",
    },
    "no_privilege_escalation": {
        "id": "P2-CIS-003", "title": "Privilege escalation is disabled",
        "remediation": "Set container securityContext.allowPrivilegeEscalation=false.",
        "needle": "allowPrivilegeEscalation: false",
    },
    "capabilities_dropped": {
        "id": "P2-CIS-004", "title": "All Linux capabilities are dropped",
        "remediation": "Add capabilities.drop: [ALL] to the container securityContext.",
        "needle": "- ALL",
    },
    "read_only_root_filesystem": {
        "id": "P2-CIS-005", "title": "Root filesystem is read-only",
        "remediation": "Set container securityContext.readOnlyRootFilesystem=true and mount writable scratch volumes.",
        "needle": "readOnlyRootFilesystem: true",
    },
    "seccomp_profile": {
        "id": "P2-CIS-006", "title": "Seccomp profile is restricted",
        "remediation": "Set pod securityContext.seccompProfile.type=RuntimeDefault (or Localhost with a reviewed profile).",
        "needle": "type: RuntimeDefault",
    },
    "no_host_network": {
        "id": "P2-CIS-007", "title": "Host network is not shared",
        "remediation": "Leave hostNetwork unset (false).",
        "needle": "hostNetwork: true",
    },
    "no_host_pid": {
        "id": "P2-CIS-008", "title": "Host PID namespace is not shared",
        "remediation": "Leave hostPID unset (false).",
        "needle": "hostPID: true",
    },
    "no_host_ipc": {
        "id": "P2-CIS-009", "title": "Host IPC namespace is not shared",
        "remediation": "Leave hostIPC unset (false).",
        "needle": "hostIPC: true",
    },
    "resource_limits": {
        "id": "P2-CIS-010", "title": "CPU and memory limits are set",
        "remediation": "Add container resources.limits for cpu and memory.",
        "needle": "limits:",
    },
    "has_probes": {
        "id": "P2-CIS-011", "title": "Liveness and readiness probes are configured",
        "remediation": "Define both readinessProbe and livenessProbe for the container.",
        "needle": "readinessProbe:",
    },
    "pod_security_enforce": {
        "id": "P2-CIS-012", "title": "Namespace enforces the restricted Pod Security Standard",
        "remediation": "Label the namespace pod-security.kubernetes.io/enforce=restricted.",
        "needle": "pod-security.kubernetes.io/enforce: restricted",
    },
    "pod_security_audit": {
        "id": "P2-CIS-013", "title": "Namespace audits the restricted Pod Security Standard",
        "remediation": "Label the namespace pod-security.kubernetes.io/audit=restricted.",
        "needle": "pod-security.kubernetes.io/audit: restricted",
    },
    "pod_security_warn": {
        "id": "P2-CIS-014", "title": "Namespace warns on the restricted Pod Security Standard",
        "remediation": "Label the namespace pod-security.kubernetes.io/warn=restricted.",
        "needle": "pod-security.kubernetes.io/warn: restricted",
    },
    "has_ingress_rules": {
        "id": "P2-CIS-015", "title": "Ingress traffic is restricted by a NetworkPolicy",
        "remediation": "Define an explicit default-deny ingress policy plus narrow allow rules.",
        "needle": "ingress:",
    },
    "has_egress_rules": {
        "id": "P2-CIS-016", "title": "Egress traffic is restricted by a NetworkPolicy",
        "remediation": "Define an explicit default-deny egress policy plus narrow allow rules.",
        "needle": "egress:",
    },
}
GENERIC_CIS_REMEDIATION = "Review the object against the restricted Pod Security Standard."


# ---------------------------------------------------------------------------
# Small, bounded I/O and sanitisation helpers
# ---------------------------------------------------------------------------
def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _root(root: Path | str | None = None) -> Path:
    return Path(root).resolve() if root is not None else PROJECT_ROOT


def _state_dir(state_dir: Path | str | None = None,
               root: Path | str | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir).resolve()
    env = os.environ.get("SCS_PHASE2_STATE_DIR", "").strip()
    if env:
        return Path(env).resolve()
    return _root(root) / DEFAULT_STATE_REL


def _rel(path: Path | str, root: Path | str | None = None) -> str:
    """Repository-relative POSIX path, redacted when outside the root."""
    base = _root(root)
    try:
        candidate = Path(path).resolve()
        return candidate.relative_to(base).as_posix()
    except (ValueError, OSError):
        return "[path]"


def _record_missing(missing: list[dict[str, str]], source: str,
                    reason: str, detail: str = "") -> None:
    entry = {"source": _sanitize_text(source), "reason": reason,
             "status": "unavailable"}
    if detail:
        entry["detail"] = _sanitize_text(detail)
    missing.append(entry)


def _read_bytes_limited(path: Path, limit: int) -> tuple[bytes | None, str]:
    """Return (bytes, status) where status is ok/missing/oversized/error."""
    try:
        if not path.is_file():
            return None, "missing"
        size = path.stat().st_size
        if size > limit:
            return None, "oversized"
        with open(path, "rb") as fh:
            return fh.read(limit + 1), "ok"
    except OSError:
        return None, "error"


def _source_label(path: Path) -> str:
    """Stable repo-relative label, even when the root is a test temp dir."""
    text = str(path).replace("\\", "/")
    for known in (VULN_REPORT, DEPENDENCY_REPORT, SECRET_REPORT, SBOM_REPORT,
                  K8S_POLICY_REPORT, ALERT_LOG, INCIDENT_LOG, ANALYSIS_LOG,
                  AUDIT_LOG, FALCO_RULES, SCHEDULER_STATE, R2_LEDGER):
        if text.endswith("/" + known):
            return known
    return _rel(path)


def _read_json(path: Path, missing: list[dict[str, str]],
               label: str | None = None) -> tuple[dict[str, Any] | None, bool]:
    source = label or _source_label(path)
    data, status = _read_bytes_limited(path, MAX_JSON_BYTES)
    if status != "ok" or data is None:
        _record_missing(missing, source, status)
        return None, False
    if len(data) > MAX_JSON_BYTES:
        _record_missing(missing, source, "oversized")
        return None, False
    try:
        obj = json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeError) as exc:
        _record_missing(missing, source, "invalid_json", str(exc)[:160])
        return None, False
    if not isinstance(obj, dict):
        _record_missing(missing, source, "unexpected_json_type", type(obj).__name__)
        return None, False
    return obj, True


def _read_jsonl(path: Path, missing: list[dict[str, str]],
                label: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Bounded JSON-lines reader. Malformed lines are skipped and counted."""
    source = label or _source_label(path)
    meta: dict[str, Any] = {"status": "ok", "lines": 0, "records": 0,
                            "corrupt": 0, "truncated": False}
    records: list[dict[str, Any]] = []
    try:
        if not path.is_file():
            meta["status"] = "missing"
            _record_missing(missing, source, "missing")
            return records, meta
        total = 0
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                total += len(line.encode("utf-8", errors="replace"))
                meta["lines"] += 1
                if (meta["lines"] > MAX_JSONL_LINES
                        or total > MAX_JSONL_BYTES):
                    meta["truncated"] = True
                    break
                stripped = line.strip()
                if not stripped:
                    continue
                if len(stripped) > MAX_LINE_BYTES:
                    meta["corrupt"] += 1
                    continue
                try:
                    obj = json.loads(stripped)
                except ValueError:
                    meta["corrupt"] += 1
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
                    meta["records"] += 1
                else:
                    meta["corrupt"] += 1
    except OSError as exc:
        meta["status"] = "error"
        _record_missing(missing, source, "unreadable", str(exc)[:160])
        return records, meta
    if meta["corrupt"]:
        _record_missing(missing, source, "corrupt_lines",
                        f"{meta['corrupt']} line(s) skipped")
    if meta["truncated"]:
        _record_missing(missing, source, "truncated", "read limits reached")
    return records, meta


def _sanitize_text(value: Any) -> str:
    """Redact secrets and filesystem paths from arbitrary evidence text."""
    if not isinstance(value, str):
        value = str(value)
    text = value.replace("\r", " ").replace("\n", " ")
    text = re.sub(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]+", r"\1[redacted]", text)
    text = re.sub(
        r"(?i)\b(token|secret|password|passwd|api[_-]?key|apikey|authorization)"
        r"\b\s*[:=]\s*\S+", r"\1=[redacted]", text)
    text = re.sub(r"[A-Za-z]:[\\/][^\s\"',)]*", "[path]", text)
    text = re.sub(r"\\\\[^\s\"',)]+", "[path]", text)
    text = re.sub(
        r"(?<![:\w/])/(?:Users|home|var|etc|tmp|opt|mnt|root|Final|app|security|"
        r"monitoring|website|k8s|logs|docs)/[^\s\"',)]*", "[path]", text)
    text = re.sub(r"\b[\w.+-]+@[\w.-]+\.\w+\b", "[email]", text)
    text = re.sub(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "[redacted]", text)
    text = re.sub(r"\b[A-Fa-f0-9]{32,}\b", "[redacted]", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:MAX_TEXT_LEN]


def _sanitize(obj: Any) -> Any:
    if isinstance(obj, str):
        return _sanitize_text(obj)
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    if isinstance(obj, Path):
        return _sanitize_text(_rel(obj))
    if isinstance(obj, dict):
        return {str(k): _sanitize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize(v) for v in obj]
    return _sanitize_text(obj)


def _parse_time(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip().replace("Z", "+00:00")
    # Python 3.10 fromisoformat only accepts microsecond precision.
    text = re.sub(r"\.(\d{7,})", lambda m: "." + m.group(1)[:6], text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _norm_severity(value: Any) -> str:
    sev = str(value or "").upper()
    return {"INFORMATIONAL": "INFO", "HIGH": "ERROR"}.get(sev, sev or "UNKNOWN")


def _sev_pct(value: Any) -> int:
    return SEVERITY_PCT.get(_norm_severity(value),
                            SEVERITY_PCT.get(str(value or "").upper(), 0))


def _sev_rank(value: Any) -> int:
    sev = _norm_severity(value)
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 0


def _escalate(value: Any, steps: int = 1) -> str:
    sev = _norm_severity(value)
    idx = _sev_rank(value)
    idx = min(len(SEVERITY_ORDER) - 1, idx + steps)
    return SEVERITY_ORDER[idx] if sev != "UNKNOWN" else "UNKNOWN"


def _workload_of(record: dict[str, Any]) -> str:
    for key in ("deployment", "workload", "container", "container_name"):
        if record.get(key):
            return _sanitize_text(record[key])
    pod = record.get("pod") or record.get("pod_name")
    if pod:
        parts = str(pod).split("-")
        if len(parts) >= 3:
            return _sanitize_text("-".join(parts[:-2]))
        return _sanitize_text(pod)
    if record.get("namespace"):
        return _sanitize_text(record["namespace"])
    return "unassigned"


def _dedupe_key(kind: str, *parts: Any) -> str:
    payload = "|".join([kind] + [str(p or "") for p in parts])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _sha256_file(path: Path) -> tuple[str | None, int | None, str]:
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(8192)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_HASH_BYTES:
                    return None, None, "too_large"
                digest.update(chunk)
    except OSError:
        return None, None, "unreadable"
    return digest.hexdigest(), size, "ok"


def _atomic_write_json(path: Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".fim-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_project_module(name: str, relative: str):
    """Import a project module from its file path without touching sys.path."""
    path = PROJECT_ROOT / relative
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(f"phase2._project_{name}", path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception:
        return None
    return module


def _open_ledger(root: Path | str | None = None) -> sqlite3.Connection | None:
    path = _root(root) / R2_LEDGER
    if not path.is_file():
        return None
    try:
        uri = path.resolve().as_uri() + "?mode=ro"
        return sqlite3.connect(uri, uri=True, timeout=2)
    except (sqlite3.Error, OSError, ValueError):
        return None


def _ledger_stats(root: Path | str | None = None,
                  missing: list[dict[str, str]] | None = None) -> dict[str, Any]:
    stats: dict[str, Any] = {"available": False}
    con = _open_ledger(root)
    if con is None:
        if missing is not None:
            _record_missing(missing, R2_LEDGER, "unavailable")
        return stats
    try:
        objects = con.execute("SELECT COUNT(*) FROM objects").fetchone()[0]
        by_status = {
            str(row[0]): int(row[1])
            for row in con.execute(
                "SELECT status, COUNT(*) FROM objects GROUP BY status ORDER BY status")
        }
        by_category = {
            str(row[0]): int(row[1])
            for row in con.execute(
                "SELECT category, COUNT(*) FROM objects GROUP BY category ORDER BY category")
        }
        last_run = con.execute(
            "SELECT status, started_at FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
        stats = {
            "available": True,
            "objects_total": int(objects),
            "objects_by_status": by_status,
            "objects_by_category": by_category,
            "failed_uploads": int(by_status.get("failed", 0)),
            "last_run_status": str(last_run[0]) if last_run else None,
            "last_run_at": str(last_run[1]) if last_run else None,
        }
    except sqlite3.Error as exc:
        stats = {"available": False, "error": "ledger_query_failed"}
        if missing is not None:
            _record_missing(missing, R2_LEDGER, "query_failed", str(exc)[:120])
    finally:
        con.close()
    return stats


# ---------------------------------------------------------------------------
# 1. Explainable container risk score
# ---------------------------------------------------------------------------
def _read_risk_evidence(root: Path, missing: list[dict[str, str]]) -> dict[str, Any]:
    ev: dict[str, Any] = {}

    vuln_path, vuln_rel = _resolve_vuln_report(root)
    vuln, ok = _read_json(vuln_path, missing)
    if ok:
        findings: list[dict[str, Any]] = []
        try:
            for result in vuln.get("Results") or []:
                if not isinstance(result, dict):
                    continue
                for item in result.get("Vulnerabilities") or []:
                    if isinstance(item, dict):
                        findings.append({
                            "id": str(item.get("VulnerabilityID") or "unknown"),
                            "package": str(item.get("PkgName") or "unknown"),
                            "severity": str(item.get("Severity") or "UNKNOWN").upper(),
                            "fixed": bool(item.get("FixedVersion")),
                        })
        except (TypeError, AttributeError):
            findings = []
            _record_missing(missing, vuln_rel, "unexpected_structure")
        ev["vulnerabilities"] = {
            "available": True, "total": len(findings),
            "counts": {sev: sum(1 for f in findings if f["severity"] == sev)
                       for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")},
            "max_severity": max((f["severity"] for f in findings),
                                key=_sev_pct, default=None),
            "critical_ids": sorted({f["id"] for f in findings
                                    if f["severity"] == "CRITICAL"})[:MAX_ITEMS],
            "artifact": _sanitize_text(vuln.get("ArtifactName") or ""),
            "scanned_at": str(vuln.get("CreatedAt") or ""),
            "source": vuln_rel,
        }
    else:
        ev["vulnerabilities"] = {"available": False, "source": vuln_rel}

    alerts, alert_meta = _read_jsonl(root / ALERT_LOG, missing)
    ev["alerts"] = {
        "available": alert_meta["status"] == "ok",
        "count": len(alerts),
        "max_severity": max((a.get("severity") for a in alerts),
                            key=lambda s: _sev_pct(s), default=None),
        "rules": sorted({_sanitize_text(a.get("rule")) for a in alerts if a.get("rule")}),
        "corrupt_lines": alert_meta["corrupt"],
    }
    incidents, inc_meta = _read_jsonl(root / INCIDENT_LOG, missing)
    results = [str(i.get("result") or "unknown") for i in incidents]
    ev["incidents"] = {
        "available": inc_meta["status"] == "ok",
        "count": len(incidents),
        "worst_result": max(results, key=lambda r: RESPONSE_RISK.get(r, 30),
                            default=None),
        "failed_count": sum(1 for r in results if r == "response_failed"),
        "corrupt_lines": inc_meta["corrupt"],
    }
    analyses, an_meta = _read_jsonl(root / ANALYSIS_LOG, missing)
    ev["analysis"] = {
        "available": an_meta["status"] == "ok",
        "count": len(analyses),
        "degraded_count": sum(1 for a in analyses if a.get("degraded")),
        "rules": sorted({_sanitize_text(a.get("event_rule")) for a in analyses
                         if a.get("event_rule")}),
        "corrupt_lines": an_meta["corrupt"],
    }

    policy, ok = _read_json(root / K8S_POLICY_REPORT, missing)
    failed: list[str] = []
    passed: list[str] = []
    not_applicable: list[str] = []
    if ok:
        for result in policy.get("results") or []:
            if not isinstance(result, dict):
                continue
            for name, check in (result.get("checks") or {}).items():
                if not isinstance(check, dict):
                    continue
                label = f"{_sanitize_text(result.get('kind') or 'object')}/{name}"
                if name == "unsupported_kind":
                    not_applicable.append(label)
                elif check.get("passed") is True:
                    passed.append(label)
                elif check.get("passed") is False:
                    failed.append(label)
                else:
                    not_applicable.append(label)
        ev["k8s_policy"] = {
            "available": True, "passed": passed, "failed": failed,
            "not_applicable": not_applicable,
            "all_passed": bool(policy.get("all_passed")),
            "scan_time": str(policy.get("scan_time") or ""),
        }
    else:
        ev["k8s_policy"] = {"available": False}

    secret, ok = _read_json(root / SECRET_REPORT, missing)
    if ok:
        ev["secret_scan"] = {
            "available": True,
            "critical": int(secret.get("critical_findings") or 0),
            "high": int(secret.get("high_findings") or 0),
            "total": int(secret.get("total_findings") or 0),
            "passed": bool(secret.get("passed")),
        }
    else:
        ev["secret_scan"] = {"available": False}

    dep, ok = _read_json(root / DEPENDENCY_REPORT, missing)
    if ok:
        ev["dependency_scan"] = {
            "available": True,
            "findings": len(dep.get("findings") or []),
            "unpinned": int(dep.get("unpinned_dependencies") or 0),
            "passed": bool(dep.get("passed")),
        }
    else:
        ev["dependency_scan"] = {"available": False}

    sbom, ok = _read_json(root / SBOM_REPORT, missing)
    ev["sbom"] = ({"available": True,
                   "components": int(sbom.get("component_count") or 0)}
                  if ok else {"available": False})

    manifests = []
    for name in ("deployment.yaml", "namespace.yaml", "network-policy.yaml",
                 "rbac.yaml", "service.yaml"):
        path = root / K8S_DIR / name
        if path.is_file():
            manifests.append(name)
        else:
            _record_missing(missing, f"{K8S_DIR}/{name}", "missing")
    ev["k8s_manifests"] = {"available": bool(manifests),
                           "files": sorted(manifests)}
    return ev


def _risk_factors(ev: dict[str, Any], scope: dict[str, Any] | None = None,
                  essential: Iterable[str] = ()) -> tuple[dict[str, Any], int]:
    """Compute weighted factors. ``scope`` overrides workload-specific signals."""
    alerts = scope["alerts"] if scope else ev["alerts"]
    incidents = scope["incidents"] if scope else ev["incidents"]
    analyses = scope["analysis"] if scope else ev["analysis"]

    essential_set = set(essential)
    unavailable = sorted(name for name in essential_set if not ev[name]["available"])

    def factor(score: int, status: str, explanation: str,
               evidence: dict[str, Any]) -> dict[str, Any]:
        return {"score": int(score), "status": status,
                "explanation": _sanitize_text(explanation),
                "evidence": _sanitize(evidence)}

    vulns = ev["vulnerabilities"]
    if vulns["available"]:
        f_vuln = factor(_sev_pct(vulns["max_severity"]), "observed",
                        "Highest severity in the vulnerability scan of the built image.",
                        {"max_severity": vulns["max_severity"],
                         "counts": vulns["counts"], "total": vulns["total"]})
    else:
        f_vuln = factor(50, "unknown",
                        "Vulnerability report unavailable; treated as unknown, never as safe.",
                        {"source": vulns.get("source", VULN_REPORT)})

    if alerts["available"]:
        f_alert = factor(_sev_pct(alerts["max_severity"]), "observed",
                         "Highest severity observed in the runtime alert log.",
                         {"max_severity": alerts["max_severity"],
                          "count": alerts["count"], "rules": alerts["rules"]})
    else:
        f_alert = factor(50, "unknown",
                         "Runtime alert log unavailable; count and severity are unknown.",
                         {"source": ALERT_LOG})

    detections = alerts["count"] + incidents["count"]
    freq_score = 0 if detections == 0 else (33 if detections <= 3 else
                                            (66 if detections <= 10 else 100))
    if alerts["available"] and incidents["available"]:
        f_freq = factor(freq_score, "observed",
                        "Detection frequency from alert and incident counts.",
                        {"alerts": alerts["count"], "incidents": incidents["count"]})
    else:
        f_freq = factor(max(freq_score, 50), "unknown",
                        "Detection frequency is incomplete because a source is unavailable.",
                        {"alerts": alerts["count"], "incidents": incidents["count"]})

    policy = ev["k8s_policy"]
    secret = ev["secret_scan"]
    dep = ev["dependency_scan"]
    violation_count = (len(policy.get("failed", [])) +
                       (secret.get("critical", 0) if secret["available"] else 0) +
                       (dep.get("unpinned", 0) if dep["available"] else 0))
    policy_score = min(violation_count * 25, 100)
    policy_ok = policy["available"] and secret["available"] and dep["available"]
    f_policy = factor(
        policy_score if policy_ok else max(policy_score, 50),
        "observed" if policy_ok else "unknown",
        "Failed Kubernetes policy checks, critical secret findings and unpinned dependencies.",
        {"failed_policy_checks": policy.get("failed", []),
         "critical_secret_findings": secret.get("critical") if secret["available"] else None,
         "unpinned_dependencies": dep.get("unpinned") if dep["available"] else None})

    if incidents["available"]:
        result = incidents["worst_result"]
        f_response = factor(RESPONSE_RISK.get(result or "none", 30), "observed",
                            "Worst incident outcome in the response log.",
                            {"worst_result": result,
                             "failed_count": incidents["failed_count"]})
    else:
        f_response = factor(50, "unknown",
                            "Incident response log unavailable; outcome is unknown.",
                            {"source": INCIDENT_LOG})

    if analyses["available"]:
        a_score = 100 if analyses["degraded_count"] else (60 if analyses["count"] else 0)
        f_analysis = factor(a_score, "observed",
                            "AI analysis is advisory only; degraded analyses raise confidence in a problem.",
                            {"count": analyses["count"],
                             "degraded_count": analyses["degraded_count"],
                             "rules": analyses["rules"]})
    else:
        f_analysis = factor(50, "unknown",
                            "AI analysis log unavailable; advisory context is unknown.",
                            {"source": ANALYSIS_LOG})

    coverage_score = round(100 * len(unavailable) / len(essential_set)) if essential_set else 0
    f_coverage = factor(coverage_score, "observed" if not unavailable else "unknown",
                        "Share of essential evidence sources that are unavailable.",
                        {"unavailable_sources": unavailable,
                         "essential_source_count": len(essential_set)})

    factors = {
        "vulnerability_severity": f_vuln,
        "runtime_alert_severity": f_alert,
        "detection_frequency": f_freq,
        "policy_violations": f_policy,
        "incident_response_status": f_response,
        "analysis_confirmation": f_analysis,
        "data_coverage": f_coverage,
    }
    weights = {
        "vulnerability_severity": 22, "runtime_alert_severity": 22,
        "detection_frequency": 12, "policy_violations": 14,
        "incident_response_status": 10, "analysis_confirmation": 8,
        "data_coverage": 12,
    }
    for name, spec in factors.items():
        if unavailable and name in ("detection_frequency", "policy_violations"):
            # These factors combine several sources; any missing source makes
            # the combined value incomplete rather than clean.
            spec["status"] = "unknown"
        spec["weight"] = weights[name]
        spec["contribution"] = round(spec["score"] * weights[name] / 100, 2)
    total = round(sum(f["contribution"] for f in factors.values()), 2)
    floor = 25 if unavailable else 0
    if total < floor:
        total = float(floor)
    return factors, floor


def _risk_level(score: float) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "NONE"


def _discover_workloads(ev: dict[str, Any], root: Path) -> list[str]:
    names: set[str] = set()
    for key in ("alerts", "incidents", "analysis"):
        records = ev.get(key, {}).get("records") or []
        for record in records:
            names.add(_workload_of(record))
    manifest = root / K8S_DIR / "deployment.yaml"
    text, status = _read_bytes_limited(manifest, MAX_TEXT_BYTES)
    if status == "ok" and text is not None:
        decoded = text.decode("utf-8", errors="replace")
        match = re.search(r"kind:\s*Deployment\b[\s\S]{0,2000}?name:\s*(\S+)", decoded)
        if match:
            names.add(_sanitize_text(match.group(1)))
    return sorted(names) or ["unassigned"]


def container_risk_score(root: Path | str | None = None) -> dict[str, Any]:
    """Explainable 0-100 container risk score with per-workload breakdown.

    Missing evidence is listed in ``missing_sources`` and applies a documented
    score floor; it is never converted into a clean bill of health.
    """
    base = _root(root)
    missing: list[dict[str, str]] = []
    ev = _read_risk_evidence(base, missing)
    essential = ("vulnerabilities", "alerts", "incidents", "analysis",
                 "k8s_policy", "secret_scan", "dependency_scan", "sbom",
                 "k8s_manifests")
    factors, floor = _risk_factors(ev, essential=essential)
    score = round(sum(f["contribution"] for f in factors.values()), 2)
    score = max(score, float(floor))

    all_alerts, _ = _read_jsonl(base / ALERT_LOG, [])
    all_incidents, _ = _read_jsonl(base / INCIDENT_LOG, [])
    all_analyses, _ = _read_jsonl(base / ANALYSIS_LOG, [])
    for key, records in (("alerts", all_alerts), ("incidents", all_incidents),
                         ("analysis", all_analyses)):
        ev[key]["records"] = records

    scorer = _load_project_module("risk_scoring", "monitoring/risk_scoring.py")
    breakdown = []
    for workload in _discover_workloads(ev, base):
        s_alerts = [a for a in all_alerts if _workload_of(a) == workload]
        s_incidents = [i for i in all_incidents if _workload_of(i) == workload]
        s_analyses = [a for a in all_analyses if _workload_of(a) == workload]
        scope = {
            "alerts": {
                "available": ev["alerts"]["available"], "count": len(s_alerts),
                "max_severity": max((a.get("severity") for a in s_alerts),
                                    key=lambda s: _sev_pct(s), default=None),
                "rules": sorted({_sanitize_text(a.get("rule")) for a in s_alerts
                                 if a.get("rule")}),
            },
            "incidents": {
                "available": ev["incidents"]["available"], "count": len(s_incidents),
                "worst_result": max(
                    (str(i.get("result") or "unknown") for i in s_incidents),
                    key=lambda r: RESPONSE_RISK.get(r, 30), default=None),
                "failed_count": sum(1 for i in s_incidents
                                    if i.get("result") == "response_failed"),
            },
            "analysis": {
                "available": ev["analysis"]["available"], "count": len(s_analyses),
                "degraded_count": sum(1 for a in s_analyses if a.get("degraded")),
                "rules": sorted({_sanitize_text(a.get("event_rule")) for a in s_analyses
                                 if a.get("event_rule")}),
            },
        }
        wf, wfloor = _risk_factors(ev, scope=scope, essential=essential)
        wscore = max(round(sum(f["contribution"] for f in wf.values()), 2),
                     float(wfloor))
        base_risk = None
        if scorer is not None and hasattr(scorer, "score_workload"):
            try:
                raw = scorer.score_workload(
                    workload,
                    vuln_findings=[{"severity": s} for s in
                                   (ev["vulnerabilities"].get("counts") or {})],
                    runtime_alerts=s_alerts,
                    detection_count=len(s_alerts) + len(s_incidents),
                    is_critical_workload=True,
                    policy_violations=ev["k8s_policy"].get("failed", []),
                    incident_status=scope["incidents"]["worst_result"] or "none",
                )
                base_risk = {"score": raw.get("score"),
                             "risk_level": raw.get("risk_level"),
                             "note": raw.get("note")}
            except Exception:
                base_risk = {"status": "unavailable"}
        breakdown.append({
            "workload": workload,
            "score": wscore,
            "risk_level": _risk_level(wscore),
            "factors": wf,
            "evidence_counts": {
                "alerts": len(s_alerts), "incidents": len(s_incidents),
                "analysis": len(s_analyses),
                "image_wide_vulnerabilities": ev["vulnerabilities"].get("total"),
            },
            "base_risk_from_monitoring_risk_scoring": base_risk,
        })
    breakdown.sort(key=lambda item: item["score"], reverse=True)

    return _sanitize({
        "score": score,
        "risk_level": _risk_level(score),
        "factors": factors,
        "breakdown": breakdown,
        "missing_sources": missing,
        "score_floor_applied": floor,
        "method": {
            "scale": "0-100",
            "weights": {name: spec["weight"] for name, spec in factors.items()},
            "note": ("Explainable indicator derived only from local evidence. "
                     "Missing sources are scored as unknown, not as safe."),
        },
        "generated_at": _utc_now(),
    })


# ---------------------------------------------------------------------------
# 2. Workload/time/severity event correlation
# ---------------------------------------------------------------------------
def correlate_events(window_seconds: int = 300,
                     root: Path | str | None = None) -> dict[str, Any]:
    """Group alerts and incidents by workload, time bucket and severity."""
    try:
        window = max(1, int(window_seconds))
    except (TypeError, ValueError):
        window = 300
    base = _root(root)
    missing: list[dict[str, str]] = []
    alerts, _ = _read_jsonl(base / ALERT_LOG, missing)
    incidents, _ = _read_jsonl(base / INCIDENT_LOG, missing)

    events: list[dict[str, Any]] = []
    for record in alerts:
        events.append({
            "source": "alert", "time": record.get("detection_time") or record.get("time"),
            "workload": _workload_of(record), "severity": _norm_severity(record.get("severity")),
            "rule": _sanitize_text(record.get("rule")), "result": None,
            "dedupe_key": str(record.get("fingerprint") or "") or _dedupe_key(
                "alert", record.get("rule"), _workload_of(record),
                record.get("time"), record.get("output")),
        })
    for record in incidents:
        events.append({
            "source": "incident", "time": record.get("time"),
            "workload": _workload_of(record), "severity": _norm_severity(record.get("severity")),
            "rule": _sanitize_text(record.get("event_rule")),
            "result": _sanitize_text(record.get("result")),
            "dedupe_key": _dedupe_key("incident", record.get("time"),
                                      record.get("event_rule"),
                                      record.get("deployment"), record.get("result")),
        })

    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []
    duplicates = 0
    for event in events:
        token = (event["source"], event["dedupe_key"])
        if token in seen:
            duplicates += 1
            continue
        seen.add(token)
        parsed = _parse_time(event["time"])
        event["parsed_time"] = parsed
        event["bucket"] = int(parsed.timestamp() // window) if parsed else "unknown"
        unique.append(event)

    grouped: dict[tuple[str, Any, str], list[dict[str, Any]]] = {}
    for event in unique:
        key = (event["workload"], event["bucket"], event["severity"])
        grouped.setdefault(key, []).append(event)

    groups: list[dict[str, Any]] = []
    escalations: list[dict[str, Any]] = []
    for (workload, bucket, severity), members in grouped.items():
        members.sort(key=lambda e: e["parsed_time"] or datetime.min.replace(tzinfo=timezone.utc))
        observed = max((m["severity"] for m in members), key=_sev_rank)
        failed = any(m["result"] == "response_failed" for m in members)
        escalated = observed
        reason = None
        if failed or _sev_rank(observed) >= _sev_rank("CRITICAL"):
            escalated = "CRITICAL"
            if failed and observed != "CRITICAL":
                reason = "response_failed escalated the group to CRITICAL"
        elif len(members) >= 2:
            escalated = _escalate(observed, 1)
            reason = "multiple distinct events in one window escalated one severity level"
        if reason and escalated != observed:
            escalations.append({
                "workload": workload, "bucket": bucket,
                "from": observed, "to": escalated, "reason": reason,
                "dedupe_keys": [m["dedupe_key"] for m in members],
            })
        groups.append({
            "workload": workload,
            "time_bucket": bucket,
            "window_seconds": window,
            "severity": severity,
            "observed_severity": observed,
            "escalated_severity": escalated,
            "event_count": len(members),
            "alert_count": sum(1 for m in members if m["source"] == "alert"),
            "incident_count": sum(1 for m in members if m["source"] == "incident"),
            "rules": sorted({m["rule"] for m in members if m["rule"]}),
            "first_time": str(members[0]["time"] or ""),
            "last_time": str(members[-1]["time"] or ""),
            "dedupe_keys": [m["dedupe_key"] for m in members],
        })
    groups.sort(key=lambda g: (str(g["time_bucket"]), g["workload"], g["severity"]))

    return _sanitize({
        "window_seconds": window,
        "events_read": len(events),
        "deduplicated_count": duplicates,
        "group_count": len(groups),
        "groups": groups,
        "escalations": escalations,
        "missing_sources": missing,
        "generated_at": _utc_now(),
    })


# ---------------------------------------------------------------------------
# 3. MITRE ATT&CK mappings (derived from monitoring/detector.py)
# ---------------------------------------------------------------------------
def mitre_mappings(root: Path | str | None = None) -> dict[str, Any]:
    """Report the mappings that actually exist for the eight sandbox rules."""
    base = _root(root)
    missing: list[dict[str, str]] = []
    detector = _load_project_module("detector", "monitoring/detector.py")
    if detector is None:
        _record_missing(missing, "monitoring/detector.py", "unavailable")
        return _sanitize({"mapping_count": 0, "mappings": [], "unmapped_rules": [],
                          "sources": [], "missing_sources": missing,
                          "generated_at": _utc_now()})

    rule_map = dict(getattr(detector, "SANDBOX_RULES", {}) or {})
    attack_map = dict(getattr(detector, "MITRE_ATTACK_MAP", {}) or {})
    yaml_path = base / FALCO_RULES
    yaml_text, status = _read_bytes_limited(yaml_path, MAX_TEXT_BYTES)
    if status != "ok" or yaml_text is None:
        _record_missing(missing, FALCO_RULES, status)
        yaml_text = b""
    decoded = yaml_text.decode("utf-8", errors="replace")

    # Descriptions are read verbatim from the Falco rule file, not invented.
    rule_descriptions: dict[str, str] = {}
    for match in re.finditer(r"^\s*-\s*rule:\s*([^\n]+)\n\s*desc:\s*([^\n]+)",
                             decoded, re.MULTILINE):
        rule_descriptions[match.group(1).strip()] = match.group(2).strip()

    mappings = []
    unmapped = []
    for rule in sorted(rule_map):
        entry = attack_map.get(rule)
        if not isinstance(entry, dict):
            unmapped.append(rule)
            continue
        technique = str(entry.get("technique") or "")
        match = re.match(r"^(T\d{4})\s*-\s*(.+)$", technique)
        if not match:
            unmapped.append(rule)
            continue
        in_yaml = rule in rule_descriptions
        mappings.append({
            "rule": rule,
            "rule_priority": str(rule_map[rule]),
            "technique_id": match.group(1),
            "technique_name": _sanitize_text(match.group(2)),
            "tactic": _sanitize_text(entry.get("tactic") or "Unknown"),
            "explanation": _sanitize_text(entry.get("description") or ""),
            "rule_description": _sanitize_text(rule_descriptions.get(rule, "")),
            "confidence": "high" if in_yaml else "medium",
            "confidence_rationale": (
                "Mapping comes from monitoring/detector.py and the rule is defined "
                "in monitoring/falco-rules/sandbox-rules.yaml"
                if in_yaml else
                "Mapping comes from monitoring/detector.py only; Falco rule file "
                "could not corroborate it"),
            "sources": ["monitoring/detector.py"] +
                       (["monitoring/falco-rules/sandbox-rules.yaml"] if in_yaml else []),
        })

    return _sanitize({
        "mapping_count": len(mappings),
        "mappings": mappings,
        "unmapped_rules": sorted(unmapped),
        "sources": ["monitoring/detector.py", FALCO_RULES],
        "missing_sources": missing,
        "generated_at": _utc_now(),
    })


# ---------------------------------------------------------------------------
# 4. CIS Kubernetes Benchmark v1.9 *subset* (explicitly not certified)
# ---------------------------------------------------------------------------
def cis_kubernetes_subset(root: Path | str | None = None) -> dict[str, Any]:
    """Local, explainable CIS-inspired checks over real manifests and report."""
    base = _root(root)
    missing: list[dict[str, str]] = []
    report, ok = _read_json(base / K8S_POLICY_REPORT, missing)
    result_list = report.get("results") or [] if ok else []
    if ok and not isinstance(result_list, list):
        result_list = []
        _record_missing(missing, K8S_POLICY_REPORT, "unexpected_structure")

    manifest_texts: dict[str, str] = {}
    for name in ("deployment.yaml", "namespace.yaml", "network-policy.yaml",
                 "rbac.yaml", "service.yaml"):
        text, status = _read_bytes_limited(base / K8S_DIR / name, MAX_TEXT_BYTES)
        if status == "ok" and text is not None:
            manifest_texts[name] = text.decode("utf-8", errors="replace")
        else:
            _record_missing(missing, f"{K8S_DIR}/{name}", status)
            manifest_texts[name] = ""

    seen_checks: set[str] = set()
    checks: list[dict[str, Any]] = []
    for result in result_list:
        if not isinstance(result, dict):
            continue
        obj_kind = _sanitize_text(result.get("kind") or "object")
        obj_name = _sanitize_text(result.get("name") or "")
        manifest = _sanitize_text(result.get("file") or "")
        for check_name, detail in (result.get("checks") or {}).items():
            spec = CIS_CHECKS.get(check_name, {})
            seen_checks.add(check_name)
            if check_name == "unsupported_kind":
                status = "not-applicable"
            elif isinstance(detail, dict) and detail.get("passed") is True:
                status = "pass"
            elif isinstance(detail, dict) and detail.get("passed") is False:
                status = "fail"
            else:
                status = "unknown"
            evidence = []
            if isinstance(detail, dict):
                if detail.get("detail"):
                    evidence.append(_sanitize_text(detail["detail"]))
                if detail.get("severity"):
                    evidence.append(f"severity={_sanitize_text(detail['severity'])}")
            evidence.append(f"validation report: {manifest or K8S_POLICY_REPORT}")
            needle = spec.get("needle")
            corroboration = "unavailable"
            if needle and manifest_texts.get(manifest):
                for line in manifest_texts[manifest].splitlines():
                    if needle in line:
                        evidence.append("manifest line: " + _sanitize_text(line.strip()))
                        corroboration = "found"
                        break
                if corroboration == "unavailable":
                    corroboration = "not-found"
            checks.append({
                "id": spec.get("id", f"P2-CIS-{len(checks) + 1:03d}"),
                "title": spec.get("title", _sanitize_text(check_name)),
                "object": f"{obj_kind}/{obj_name}".rstrip("/"),
                "manifest": manifest,
                "status": status,
                "severity": _sanitize_text(detail.get("severity")) if isinstance(detail, dict) else "UNKNOWN",
                "evidence": evidence,
                "manifest_corroboration": corroboration,
                "remediation": spec.get("remediation", GENERIC_CIS_REMEDIATION),
            })

    # Expected checks with no report entry are reported as unknown, not passed.
    for check_name, spec in CIS_CHECKS.items():
        if check_name in seen_checks:
            continue
        checks.append({
            "id": spec["id"], "title": spec["title"], "object": "not-reported",
            "manifest": "", "status": "unknown", "severity": "UNKNOWN",
            "evidence": [f"no result for this check in {K8S_POLICY_REPORT}"],
            "manifest_corroboration": "unavailable",
            "remediation": spec["remediation"],
        })
    checks.sort(key=lambda item: item["id"])
    summary = {status: sum(1 for c in checks if c["status"] == status)
               for status in ("pass", "fail", "unknown", "not-applicable")}
    return _sanitize({
        "benchmark": BENCHMARK_CLAIM,
        "certified": False,
        "scope": "Local k8s manifests and local policy validation report only.",
        "disclaimer": ("Self-assessed subset of controls. No CIS certification, "
                       "no cluster enumeration, and no external audit is implied."),
        "source_report": K8S_POLICY_REPORT,
        "check_count": len(checks),
        "summary": summary,
        "checks": checks,
        "missing_sources": missing,
        "generated_at": _utc_now(),
    })


# ---------------------------------------------------------------------------
# 5. File integrity monitoring (allow-listed paths, atomic baseline writes)
# ---------------------------------------------------------------------------
def _fim_paths(root: Path, paths: Iterable[Path | str] | None) -> list[str]:
    """Resolve an explicit subset of the allow-list; never widen the allow-list."""
    allowed: list[str] = []
    if paths is None:
        # Expand the allow-list against the repository, never an arbitrary tree.
        for pattern in DEFAULT_FIM_PATTERNS:
            try:
                found = sorted(root.glob(pattern))
            except (OSError, ValueError):
                continue
            for candidate in found:
                if candidate.is_file():
                    rel = _rel(candidate, root)
                    if rel != "[path]" and rel not in allowed:
                        allowed.append(rel)
        return sorted(allowed)

    for raw in paths:
        text = str(raw).replace("\\", "/").strip().lstrip("./")
        if not text or text.startswith("/") or re.match(r"^[A-Za-z]:", text):
            continue
        if ".." in Path(text).parts:
            continue
        matched = False
        for pattern in DEFAULT_FIM_PATTERNS:
            if text == pattern or re.fullmatch(
                    re.escape(pattern).replace(r"\*", r"[^/]*"), text):
                matched = True
                break
        if matched:
            path = root / text
            if path.is_file():
                rel = _rel(path, root)
                if rel != "[path]" and rel not in allowed:
                    allowed.append(rel)
    return sorted(allowed)


def _baseline_path(state_dir: Path | str | None, root: Path | str | None) -> Path:
    return _state_dir(state_dir, root) / FIM_BASENAME


def file_integrity_baseline(paths: Iterable[Path | str] | None = None,
                            root: Path | str | None = None,
                            state_dir: Path | str | None = None) -> dict[str, Any]:
    """Create or replace a SHA-256 baseline for explicitly allowed files."""
    base = _root(root)
    selected = _fim_paths(base, paths)
    missing: list[dict[str, str]] = []
    files: dict[str, Any] = {}
    for rel in selected:
        digest, size, status = _sha256_file(base / rel)
        if status != "ok" or digest is None:
            _record_missing(missing, rel, status)
            files[rel] = {"sha256": None, "size": None, "status": "unavailable"}
        else:
            files[rel] = {"sha256": digest, "size": size, "status": "ok"}
    created = _utc_now()
    baseline = {
        "schema_version": 1,
        "algorithm": "sha256",
        "path_space": "repository-relative",
        "created_at": created,
        "files": files,
    }
    target = _baseline_path(state_dir, root)
    _atomic_write_json(target, baseline)
    return _sanitize({
        "baseline_path": _rel(target, base),
        "created_at": created,
        "file_count": len(files),
        "files": files,
        "missing_sources": missing,
        "status": "created" if not missing else "created_with_unavailable_files",
        "generated_at": _utc_now(),
    })


def file_integrity_check(root: Path | str | None = None,
                         state_dir: Path | str | None = None) -> dict[str, Any]:
    """Compare current allow-listed files with the stored baseline."""
    base = _root(root)
    target = _baseline_path(state_dir, root)
    raw, status = _read_bytes_limited(target, MAX_JSON_BYTES)
    if status != "ok" or raw is None:
        return _sanitize({
            "status": "no_baseline",
            "reason": status,
            "baseline_path": _rel(target, base),
            "changes": [],
            "checked_paths": _fim_paths(base, None),
            "summary": {},
            "guidance": "Run file_integrity_baseline() on a trusted snapshot first.",
            "checked_at": _utc_now(),
        })
    try:
        baseline = json.loads(raw.decode("utf-8", errors="replace"))
        stored = baseline.get("files")
        if not isinstance(stored, dict):
            raise ValueError("missing files map")
    except (ValueError, AttributeError, TypeError) as exc:
        return _sanitize({
            "status": "baseline_invalid", "reason": str(exc)[:120],
            "baseline_path": _rel(target, base), "changes": [],
            "summary": {}, "checked_at": _utc_now(),
        })

    candidates = set(_fim_paths(base, None)) | {
        str(k).replace("\\", "/") for k in stored if isinstance(k, str)}
    candidates = {c for c in candidates if c in _fim_paths(base, None)}
    missing: list[dict[str, str]] = []
    files: dict[str, Any] = {}
    changes: list[dict[str, Any]] = []
    for rel in sorted(candidates):
        entry = stored.get(rel)
        digest, size, hash_status = _sha256_file(base / rel)
        if hash_status != "ok" or digest is None:
            _record_missing(missing, rel, hash_status)
            files[rel] = {"status": "unavailable"}
            changes.append({"path": rel, "status": "unavailable",
                            "detail": "file could not be hashed"})
            continue
        if not isinstance(entry, dict) or entry.get("sha256") is None:
            change = "added"
        elif str(entry.get("sha256")) != digest:
            change = "modified"
        else:
            change = "unchanged"
        files[rel] = {"status": change, "sha256": digest, "size": size}
        if change != "unchanged":
            changes.append({
                "path": rel, "status": change,
                "expected": (str(entry.get("sha256") or "")[:16]
                             if isinstance(entry, dict) else None),
                "actual": digest[:16],
                "detail": {
                    "added": "file is present but absent from the baseline",
                    "modified": "SHA-256 differs from the baseline",
                }.get(change, ""),
            })
    for rel in sorted(set(stored) - candidates):
        changes.append({"path": rel, "status": "deleted",
                        "detail": "baseline file no longer present in allow-list"})
        files[rel] = {"status": "deleted"}

    summary = {status: sum(1 for c in changes if c["status"] == status)
               for status in ("added", "modified", "deleted", "unavailable")}
    overall = ("clean" if not changes else
               "unknown" if summary["unavailable"] and not any(
                   k in ("added", "modified", "deleted") and v
                   for k, v in summary.items()) else "changes_detected")
    return _sanitize({
        "status": overall,
        "baseline_path": _rel(target, base),
        "baseline_created_at": baseline.get("created_at"),
        "checked_paths": sorted(candidates),
        "files": files,
        "changes": changes,
        "summary": summary,
        "missing_sources": missing,
        "checked_at": _utc_now(),
    })


# ---------------------------------------------------------------------------
# 6. In-app notifications (no delivery network calls)
# ---------------------------------------------------------------------------
def notification_events(root: Path | str | None = None) -> dict[str, Any]:
    """Derive deduplicated in-app notifications from real local evidence."""
    base = _root(root)
    missing: list[dict[str, str]] = []
    events: list[dict[str, Any]] = []

    def add(kind: str, severity: str, timestamp: Any, summary: str,
            dedupe_parts: Iterable[Any], source: str,
            evidence: dict[str, Any] | None = None) -> None:
        if any(e["dedupe_key"] == _dedupe_key(kind, *dedupe_parts) for e in events):
            return
        events.append({
            "dedupe_key": _dedupe_key(kind, *dedupe_parts),
            "kind": kind,
            "severity": _norm_severity(severity),
            "timestamp": str(timestamp or "") or None,
            "summary": _sanitize_text(summary),
            "source": source,
            "evidence": _sanitize(evidence or {}),
            "delivery_status": "in_app",
            "channels": ["in_app"],
        })

    incidents, _ = _read_jsonl(base / INCIDENT_LOG, missing)
    for inc in incidents:
        result = _sanitize_text(inc.get("result") or "unknown")
        severity = ("CRITICAL" if result == "response_failed" else
                    inc.get("severity") or "INFO")
        add("incident", severity, inc.get("time"),
            f"Incident {result}: {_sanitize_text(inc.get('event_rule'))} on "
            f"{_workload_of(inc)}",
            (inc.get("time"), inc.get("event_rule"), inc.get("deployment"), result),
            INCIDENT_LOG,
            {"result": result, "response_action": inc.get("response_action"),
             "deployment": _workload_of(inc)})
        for step in inc.get("steps") or []:
            if not isinstance(step, dict):
                continue
            state = _sanitize_text(step.get("status") or "")
            if state == "failed":
                add("response_failure", "CRITICAL", step.get("time"),
                    f"Response step {_sanitize_text(step.get('step'))} failed: "
                    f"{_sanitize_text(step.get('detail'))}",
                    (inc.get("time"), step.get("step"), step.get("time")),
                    INCIDENT_LOG, {"step": step.get("step"), "status": state})
            elif result in ("response_complete", "dry_run_planned") and \
                    _sanitize_text(step.get("step")) == "health_check":
                add("recovery", "INFO", step.get("time"),
                    f"Recovery verification {state} for {_workload_of(inc)}",
                    (inc.get("time"), "recovery", step.get("time")),
                    INCIDENT_LOG, {"step": step.get("step"), "status": state})

    alerts, _ = _read_jsonl(base / ALERT_LOG, missing)
    for alert in alerts[:MAX_ITEMS]:
        severity = _norm_severity(alert.get("severity"))
        if _sev_rank(severity) < _sev_rank("WARNING"):
            continue
        add("runtime_alert", severity, alert.get("time"),
            f"{_sanitize_text(alert.get('rule'))} detected on {_workload_of(alert)}",
            (alert.get("fingerprint") or "", alert.get("rule"),
             _workload_of(alert), alert.get("time")),
            ALERT_LOG, {"rule": alert.get("rule"), "workload": _workload_of(alert)})

    vuln, ok = _read_json(base / VULN_REPORT, missing)
    if ok:
        critical: list[dict[str, Any]] = []
        high_count = 0
        for result in vuln.get("Results") or []:
            if not isinstance(result, dict):
                continue
            for item in result.get("Vulnerabilities") or []:
                if not isinstance(item, dict):
                    continue
                sev = str(item.get("Severity") or "").upper()
                if sev == "CRITICAL":
                    critical.append(item)
                elif sev == "HIGH":
                    high_count += 1
        for item in critical[:MAX_ITEMS]:
            add("critical_vulnerability", "CRITICAL",
                vuln.get("CreatedAt"),
                f"Critical vulnerability {_sanitize_text(item.get('VulnerabilityID'))} "
                f"in {_sanitize_text(item.get('PkgName'))}",
                ("vuln", item.get("VulnerabilityID"), item.get("PkgName")),
                VULN_REPORT,
                {"id": item.get("VulnerabilityID"), "package": item.get("PkgName"),
                 "fixed": bool(item.get("FixedVersion"))})
        if high_count:
            add("vulnerability_summary", "WARNING", vuln.get("CreatedAt"),
                f"{high_count} high-severity vulnerability finding(s) in the scanned image",
                ("vuln-summary", vuln.get("ReportID"), high_count), VULN_REPORT,
                {"high_findings": high_count})

    scheduler_raw, scheduler_status = _read_bytes_limited(base / SCHEDULER_STATE, MAX_JSON_BYTES)
    if scheduler_status != "ok" or scheduler_raw is None:
        _record_missing(missing, SCHEDULER_STATE, scheduler_status)
        add("scheduler", "WARNING", None,
            "Scheduler health state is unavailable (never treated as healthy)",
            ("scheduler", "unavailable"), SCHEDULER_STATE, {})
    else:
        try:
            sched = json.loads(scheduler_raw.decode("utf-8", errors="replace"))
        except ValueError:
            sched = {}
        if not isinstance(sched, dict) or not sched:
            _record_missing(missing, SCHEDULER_STATE, "invalid_json")
            add("scheduler", "WARNING", None,
                "Scheduler health state is invalid (never treated as healthy)",
                ("scheduler", "invalid"), SCHEDULER_STATE, {})
        else:
            state = _sanitize_text(sched.get("state") or "unknown")
            last = _sanitize_text(sched.get("last_state") or "unknown")
            error = _sanitize_text(sched.get("last_error") or "")
            healthy = state in ("running", "healthy") and last in ("healthy", "ok")
            severity = "INFO" if healthy and not error else "WARNING"
            summary = (f"Scheduler state={state}, last_state={last}"
                       + (f", last_error={error}" if error else ""))
            add("scheduler", severity, sched.get("updated_at") or sched.get("last_cycle_at"),
                summary, ("scheduler", state, last, sched.get("last_cycle_at")),
                SCHEDULER_STATE,
                {"state": state, "last_state": last, "last_exit_code": sched.get("last_exit_code")})

    ledger = _ledger_stats(base, missing)
    if not ledger["available"]:
        add("r2_ledger", "WARNING", None,
            "R2 evidence ledger is unavailable (archive health unknown)",
            ("r2-ledger", "unavailable"), R2_LEDGER, {})
    else:
        failed = int(ledger["failed_uploads"])
        last_run = _sanitize_text(ledger["last_run_status"] or "unknown")
        severity = "WARNING" if failed or last_run not in ("healthy", "ok") else "INFO"
        add("r2_ledger", severity, ledger["last_run_at"],
            f"R2 ledger: {ledger['objects_total']} object(s), {failed} failed, "
            f"last run {last_run}",
            ("r2-ledger", ledger["objects_total"], failed, last_run),
            R2_LEDGER, ledger)

    events.sort(key=lambda e: (_parse_time(e["timestamp"]) or
                               datetime.min.replace(tzinfo=timezone.utc)))
    if len(events) > MAX_ITEMS:
        events = events[:MAX_ITEMS]

    channels = ["in_app"]
    if os.environ.get("SMTP_HOST", "").strip():
        channels.append("email")
    if (os.environ.get("TELEGRAM_BOT_TOKEN", "").strip() and
            os.environ.get("TELEGRAM_CHAT_ID", "").strip()):
        channels.append("telegram")
    return _sanitize({
        "generated_at": _utc_now(),
        "event_count": len(events),
        "events": events,
        "delivery": {
            "channels": channels,
            "configured_channel_names_only": True,
            "in_app_status": "in_app",
            "network_delivery_attempted": False,
            "note": "External channels are opt-in via environment variables; "
                    "this function only prepares in-app events.",
        },
        "missing_sources": missing,
    })


# ---------------------------------------------------------------------------
# 7. Combined incident timeline
# ---------------------------------------------------------------------------
def incident_timeline(root: Path | str | None = None) -> dict[str, Any]:
    """Chronological events from detections, responses, analysis and evidence."""
    base = _root(root)
    missing: list[dict[str, str]] = []
    timeline: list[dict[str, Any]] = []

    def add(time: Any, kind: str, source: str, description: str,
            workload: str = "", severity: str = "", extra: dict | None = None) -> None:
        entry = {
            "time": str(time or "") or None,
            "type": kind,
            "source": source,
            "workload": _sanitize_text(workload),
            "severity": _norm_severity(severity) if severity else None,
            "description": _sanitize_text(description),
            "parsed_time": _parse_time(time),
        }
        if extra:
            entry["details"] = _sanitize(extra)
        timeline.append(entry)

    alerts, _ = _read_jsonl(base / ALERT_LOG, missing)
    for a in alerts:
        add(a.get("detection_time") or a.get("time"), "detection", "falco-detector",
            f"{_sanitize_text(a.get('rule'))}: {_sanitize_text(a.get('output'))}",
            _workload_of(a), a.get("severity"),
            {"fingerprint": a.get("fingerprint")})
    incidents, _ = _read_jsonl(base / INCIDENT_LOG, missing)
    for inc in incidents:
        for step in inc.get("steps") or []:
            if isinstance(step, dict):
                add(step.get("time"), "response_step", "automated-response",
                    f"{_sanitize_text(step.get('step'))}: "
                    f"{_sanitize_text(step.get('detail'))}",
                    _workload_of(inc), inc.get("severity"),
                    {"status": step.get("status")})
        add(inc.get("time"), "incident", "automated-response",
            f"Incident result: {_sanitize_text(inc.get('result'))} "
            f"({_sanitize_text(inc.get('response_action'))})",
            _workload_of(inc), inc.get("severity"),
            {"result": inc.get("result"), "dry_run": inc.get("dry_run")})
    analyses, _ = _read_jsonl(base / ANALYSIS_LOG, missing)
    for an in analyses:
        add(an.get("created") or an.get("incident_time"), "analysis", "ai-advisory",
            f"{_sanitize_text(an.get('summary'))} "
            f"[{_sanitize_text(an.get('threat_classification'))}]",
            _sanitize_text(an.get("deployment") or an.get("namespace")),
            an.get("severity"),
            {"analysis_id": an.get("analysis_id"), "degraded": an.get("degraded"),
             "model": an.get("model")})
    audit, _ = _read_jsonl(base / AUDIT_LOG, missing)
    for au in audit:
        add(au.get("timestamp"), "investigation", "audit-log",
            f"{_sanitize_text(au.get('event_type'))}: "
            f"{_sanitize_text(au.get('action'))} -> {_sanitize_text(au.get('result'))}",
            _sanitize_text(au.get("affected_workload")), "",
            {"actor": au.get("actor"), "event_id": au.get("event_id")})

    backups = base / BACKUP_DIR
    if backups.is_dir():
        try:
            manifests = sorted(backups.glob("*/backup-manifest.json"))[:MAX_ITEMS]
        except OSError:
            manifests = []
        for path in manifests:
            try:
                raw, st = _read_bytes_limited(path, MAX_JSON_BYTES)
                if st != "ok" or raw is None:
                    continue
                obj = json.loads(raw.decode("utf-8", errors="replace"))
            except (ValueError, OSError):
                continue
            if isinstance(obj, dict):
                add(obj.get("created_at"), "recovery", "disaster-recovery",
                    f"Configuration backup {_sanitize_text(obj.get('backup_name'))} created",
                    "", "", {"files": len(obj.get("files") or [])})

    con = _open_ledger(base)
    if con is None:
        _record_missing(missing, R2_LEDGER, "unavailable")
    else:
        try:
            for key, category, status, uploaded in con.execute(
                    "SELECT key, category, status, uploaded_at FROM objects "
                    "ORDER BY COALESCE(uploaded_at, created_at) DESC LIMIT 30"):
                add(uploaded or key, "evidence_upload", "r2-ledger",
                    f"R2 object {_sanitize_text(key)} ({_sanitize_text(category)}) "
                    f"status={_sanitize_text(status)}",
                    "", "", {"category": category, "status": status})
            for run_id, started, status in con.execute(
                    "SELECT run_id, started_at, status FROM runs "
                    "ORDER BY started_at DESC LIMIT 20"):
                add(started, "evidence_run", "r2-ledger",
                    f"R2 sync run {_sanitize_text(run_id)}: {_sanitize_text(status)}",
                    "", "", {"run_id": run_id, "status": status})
        except sqlite3.Error as exc:
            _record_missing(missing, R2_LEDGER, "query_failed", str(exc)[:120])
        finally:
            con.close()

    fallback = datetime.min.replace(tzinfo=timezone.utc)
    timeline.sort(key=lambda e: (e["parsed_time"] or fallback,
                                 str(e["type"]), str(e["source"])))
    for entry in timeline:
        entry.pop("parsed_time", None)
    if len(timeline) > MAX_ITEMS:
        timeline = timeline[:MAX_ITEMS]
    return _sanitize({
        "generated_at": _utc_now(),
        "event_count": len(timeline),
        "events": timeline,
        "missing_sources": missing,
        "sources": [ALERT_LOG, INCIDENT_LOG, ANALYSIS_LOG, AUDIT_LOG, R2_LEDGER],
    })


# ---------------------------------------------------------------------------
# 8. JSON / minimal PDF reports
# ---------------------------------------------------------------------------
def security_report_json(root: Path | str | None = None,
                         state_dir: Path | str | None = None) -> dict[str, Any]:
    """Assemble a sanitised JSON report from all enhancement functions."""
    risk = container_risk_score(root=root)
    correlation = correlate_events(root=root)
    mitre = mitre_mappings(root=root)
    cis = cis_kubernetes_subset(root=root)
    fim = file_integrity_check(root=root, state_dir=state_dir)
    notifications = notification_events(root=root)
    timeline = incident_timeline(root=root)
    report = {
        "title": "Phase 2 Security Enhancements Report",
        "generated_at": _utc_now(),
        "scope": "Local evidence only; no network calls and no cluster changes.",
        "disclaimer": ("Heuristic, self-assessed indicators. CIS coverage is a "
                       "non-certified subset; MITRE mappings are advisory."),
        "container_risk": risk,
        "event_correlation": correlation,
        "mitre_attack": mitre,
        "cis_kubernetes": cis,
        "file_integrity": fim,
        "notifications": notifications,
        "incident_timeline": timeline,
        "summary": {
            "risk_score": risk["score"],
            "risk_level": risk["risk_level"],
            "missing_evidence_sources": len(risk["missing_sources"]),
            "correlation_groups": correlation["group_count"],
            "escalations": len(correlation["escalations"]),
            "mitre_mappings": mitre["mapping_count"],
            "cis_checks_by_status": cis["summary"],
            "cis_benchmark": BENCHMARK_CLAIM,
            "fim_status": fim["status"],
            "fim_changes": len(fim.get("changes", [])),
            "notification_events": notifications["event_count"],
            "timeline_events": timeline["event_count"],
        },
    }
    return _sanitize(report)


def _report_lines(report: dict[str, Any]) -> list[str]:
    summary = report["summary"]
    risk = report["container_risk"]
    lines = [
        "Phase 2 Security Enhancements Report",
        "Generated: " + str(report["generated_at"]),
        "Scope: " + str(report["scope"]),
        "",
        f"Container risk score: {summary['risk_score']} ({summary['risk_level']})",
        f"Missing evidence sources: {summary['missing_evidence_sources']}",
        f"Score floor applied: {risk.get('score_floor_applied', 0)}",
        "",
        "Top risk factors:",
    ]
    factors = risk.get("factors") or {}
    for name, spec in sorted(factors.items(),
                             key=lambda kv: kv[1].get("contribution", 0),
                             reverse=True)[:6]:
        lines.append(f"  {name}: {spec.get('score')}/100 "
                     f"(weight {spec.get('weight')}, "
                     f"contribution {spec.get('contribution')}, "
                     f"status {spec.get('status')})")
    lines += [
        "",
        "Per-workload breakdown:",
    ]
    for item in (risk.get("breakdown") or [])[:5]:
        lines.append(f"  {item.get('workload')}: {item.get('score')} "
                     f"({item.get('risk_level')})")
    cis = summary.get("cis_checks_by_status") or {}
    lines += [
        "",
        "CIS Kubernetes Benchmark v1.9 subset (not certified):",
        "  pass={pass} fail={fail} unknown={unknown} n/a={not-applicable}".format(
            **cis),
        f"MITRE ATT&CK mappings: {summary['mitre_mappings']}",
        f"Correlation groups: {summary['correlation_groups']} "
        f"(escalations: {summary['escalations']})",
        f"File integrity: {summary['fim_status']} "
        f"({summary['fim_changes']} change(s))",
        f"In-app notifications: {summary['notification_events']}",
        f"Timeline events: {summary['timeline_events']}",
        "",
        "Recent timeline entries:",
    ]
    for event in (report["incident_timeline"].get("events") or [])[:8]:
        lines.append(f"  {event.get('time') or 'unknown'} "
                     f"{event.get('type')}: {event.get('description')}")
    lines += [
        "",
        "No credentials, tokens or absolute paths are included in this report.",
        report["disclaimer"],
    ]
    return [_sanitize_text(line) for line in lines]


def _pdf_escape(text: str) -> str:
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def _build_pdf(lines: list[str]) -> bytes:
    """Build a minimal, valid single-page PDF without external libraries."""
    content_lines = ["BT", "/F1 9 Tf", "12 TL", "50 742 Td"]
    for line in lines[:58]:
        content_lines.append(f"({_pdf_escape(line)}) Tj")
        content_lines.append("T*")
    content_lines.append("ET")
    content = ("\n".join(content_lines) + "\n").encode("latin-1")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
         b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" +
        content + b"endstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    xref_offset = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode("ascii")
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode("ascii")
    out += (f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n").encode("ascii")
    return bytes(out)


def security_report_pdf(root: Path | str | None = None,
                        state_dir: Path | str | None = None) -> bytes:
    """Return a minimal valid PDF containing the sanitised report text."""
    return _build_pdf(_report_lines(security_report_json(root=root, state_dir=state_dir)))


__all__ = [
    "container_risk_score", "correlate_events", "mitre_mappings",
    "cis_kubernetes_subset", "file_integrity_baseline", "file_integrity_check",
    "notification_events", "incident_timeline", "security_report_json",
    "security_report_pdf", "BENCHMARK_CLAIM",
]
