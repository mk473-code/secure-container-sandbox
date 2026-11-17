"""Lightweight supply-chain adapters. Missing tools are unavailable, never pass.

Trivy is the single scanner: source/dependencies/secrets/misconfiguration/SBOM.
Cosign is optional. No private signing key is generated or stored by this code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from phase2.storage import utcnow


def trivy_scan(target, mode='source', timeout=300):
    identity = {'mode': mode, 'target': str(target)[:255], 'time': utcnow()}
    exe = shutil.which('trivy')
    if not exe:
        return {'available': False, 'result': 'unavailable', 'reason': 'trivy executable not installed', **identity}
    if mode not in ('source', 'image', 'sbom'):
        raise ValueError('invalid scan mode')
    if mode == 'image':
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,254}', target):
            raise ValueError('invalid image reference')
        args = ['image', '--scanners', 'vuln,secret,misconfig', '--format', 'json', target]
    elif mode == 'sbom':
        args = ['fs', '--format', 'cyclonedx', '--scanners', 'vuln', str(Path(target).resolve())]
    else:
        args = ['fs', '--scanners', 'vuln,secret,misconfig', '--format', 'json', str(Path(target).resolve())]
    try:
        result = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            return {'available': True, 'result': 'error', 'exit_code': result.returncode, **identity}
        report = json.loads(result.stdout)
        if not isinstance(report, dict):
            raise ValueError('scan report must be an object')
        if mode == 'sbom':
            if (report.get('bomFormat') != 'CycloneDX' or
                    not isinstance(report.get('specVersion'), str) or
                    not isinstance(report.get('components', []), list)):
                raise ValueError('unexpected SBOM format')
            return {'available': True, 'result': 'generated', 'time': utcnow(), **identity, 'sbom': report}
        # A scanner exit code plus {} is not evidence of a clean scan.
        # Support the versioned JSON envelope; fail closed on unknown formats.
        if (report.get('SchemaVersion') != 2 or not isinstance(report.get('ArtifactName'), str)
                or not isinstance(report.get('Results'), list)):
            raise ValueError('unsupported_or_incomplete_trivy_report')
        if not report['Results']:
            return {'available': True, 'result': 'unassessed', 'time': utcnow(), **identity,
                    'reason': 'scanner reported no assessed targets'}
        for entry in report['Results']:
            if (not isinstance(entry, dict) or not isinstance(entry.get('Target'), str)
                    or entry.get('Class') not in ('os-pkgs', 'lang-pkgs', 'config', 'secret')):
                raise ValueError('invalid scan result')
            for key in ('Vulnerabilities', 'Secrets', 'Misconfigurations'):
                rows = entry.get(key) or []
                if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                    raise ValueError('invalid scanner findings')
            for finding in entry.get('Vulnerabilities') or []:
                if finding.get('Severity') not in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
                    raise ValueError('invalid vulnerability severity')
            for finding in entry.get('Misconfigurations') or []:
                if finding.get('Status') not in ('PASS', 'FAIL', 'EXCEPTION'):
                    raise ValueError('invalid misconfiguration status')
        vulns = [v for r in report['Results'] for v in (r.get('Vulnerabilities') or [])]
        secrets = [s for r in report.get('Results', []) for s in (r.get('Secrets') or [])]
        misconfig = [m for r in report.get('Results', []) for m in (r.get('Misconfigurations') or []) if m.get('Status') == 'FAIL']
        # Never persist or return raw secret matches/snippets.
        findings = [{k: v.get(k) for k in ('VulnerabilityID', 'PkgName', 'InstalledVersion', 'FixedVersion', 'Severity')}
                    for v in vulns]
        blocked = any(v.get('Severity') in ('HIGH', 'CRITICAL') for v in vulns)
        return {'available': True, 'result': 'BLOCK' if blocked or secrets or misconfig else 'PASS',
                'time': utcnow(), **identity, 'vulnerabilities': findings, 'secret_count': len(secrets),
                'misconfiguration_count': len(misconfig),
                'policy': 'HIGH/CRITICAL vulnerabilities, any detected secret or failed misconfiguration block'}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, ValueError, TypeError, AttributeError) as exc:
        return {'available': True, 'result': 'error', 'reason': type(exc).__name__, **identity}


def verify_signature(image, public_key):
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}', image):
        raise ValueError('signature verification requires a digest-pinned image')
    exe = shutil.which('cosign')
    if not exe:
        return {'available': False, 'verified': False, 'reason': 'cosign not installed'}
    try:
        result = subprocess.run([exe, 'verify', '--key', str(Path(public_key).resolve()), image],
                                capture_output=True, text=True, timeout=60)
        return {'available': True, 'verified': result.returncode == 0,
                'exit_code': result.returncode, 'identity': image}
    except (OSError, subprocess.TimeoutExpired):
        return {'available': True, 'verified': False, 'reason': 'verification_failed'}


def dockerfile_checks(text):
    lines = [s.strip() for s in text.splitlines() if s.strip() and not s.lstrip().startswith('#')]
    users = [l.split(None, 1)[1] for l in lines if l.upper().startswith('USER ')]
    issues = []
    if not users or users[-1] in ('root', '0', '0:0'):
        issues.append('final USER must be non-root')
    if any(l.upper().startswith('FROM ') and '@sha256:' not in l for l in lines):
        issues.append('base image not pinned by digest')
    if any(l.upper().startswith('ADD HTTP') for l in lines):
        issues.append('remote ADD requires separately verified checksum')
    return {'mode': 'static heuristic, not a runtime audit', 'issues': issues, 'pass': not issues}


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('mode', choices=['source', 'image', 'sbom'])
    p.add_argument('target')
    p.add_argument('--retain', action='store_true', help='Store sanitized results in SCS_DATA_DIR for dashboard reads')
    args = p.parse_args()
    output = trivy_scan(args.target, args.mode)
    if args.retain:
        from phase2.storage import append_jsonl, data_root
        # SBOM may contain internal package names; retained records require API auth.
        append_jsonl(data_root() / 'supply-chain.jsonl', output)
    print(json.dumps(output, indent=2))
    sys.exit(0 if output.get('result') in ('PASS', 'generated') else 1)
