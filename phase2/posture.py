"""Policy-as-code audits for Kubernetes objects. Never applies manifests."""
from phase2.response import verify_controls


def audit_objects(objects):
    violations = []
    kinds = {}
    for obj in objects:
        kind = obj.get('kind')
        kinds[kind] = kinds.get(kind, 0) + 1
        name = obj.get('metadata', {}).get('name', '?')
        def add(reason):
            violations.append({'kind': kind, 'name': name, 'reason': reason})
        if kind in ('Deployment', 'StatefulSet', 'DaemonSet'):
            try:
                verify_controls(obj)
            except ValueError as exc:
                add(str(exc))
            for c in obj.get('spec', {}).get('template', {}).get('spec', {}).get('containers', []):
                if '@sha256:' not in c.get('image', ''):
                    add('image_not_digest_pinned')
        elif kind == 'Namespace':
            if obj.get('metadata', {}).get('labels', {}).get('pod-security.kubernetes.io/enforce') != 'restricted':
                add('restricted_pod_security_not_enforced')
        elif kind in ('Role', 'ClusterRole'):
            for rule in obj.get('rules', []):
                if any('*' in rule.get(key, []) for key in ('apiGroups', 'resources', 'verbs')):
                    add('wildcard_rbac')
                if 'secrets' in rule.get('resources', []):
                    add('secret_access_requires_review')
                if 'namespaces' in rule.get('resources', []) and 'list' in rule.get('verbs', []):
                    add('cluster_namespace_listing_requires_review')
        elif kind == 'Service':
            if obj.get('spec', {}).get('type', 'ClusterIP') in ('LoadBalancer', 'NodePort'):
                add('external_service_exposure_requires_review')
    if not kinds.get('NetworkPolicy'):
        violations.append({'kind': 'NetworkPolicy', 'name': '*', 'reason': 'network_policy_not_observed'})
    return {'violations': violations, 'object_counts': kinds,
            'network_enforcement': 'unverified: requires CNI support and permitted/denied live probes',
            'scope': 'static checks of supplied objects, not complete cluster security'}


if __name__ == '__main__':
    import argparse
    import json
    from pathlib import Path
    from phase2.storage import append_jsonl, data_root, utcnow
    parser = argparse.ArgumentParser(description='Audit operator-supplied kubectl JSON without cluster effects')
    parser.add_argument('objects', help='JSON List or array captured read-only from your existing cluster')
    parser.add_argument('--retain', action='store_true')
    args = parser.parse_args()
    source = json.loads(Path(args.objects).read_text())
    if isinstance(source, dict) and isinstance(source.get('items'), list):
        source = source['items']
    if not isinstance(source, list) or len(source) > 1000:
        raise ValueError('Expected an array/List of at most 1000 Kubernetes objects')
    result = audit_objects(source)
    result['time'] = utcnow()
    if args.retain:
        append_jsonl(data_root() / 'posture.jsonl', result)
    print(json.dumps(result, indent=2))
