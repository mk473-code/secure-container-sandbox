"""Fail-closed response with live Kubernetes ownership and replacement proof.

Run on a trusted management process, NEVER inside an untrusted workload.
All subprocess arguments are generated from local policy and Kubernetes
metadata, not event output. No shell is used. Live effects are opt-in.
"""
import json
import os
import re
from pathlib import Path
import subprocess
import time

from phase2.events import normalize, validate_fresh, parse_time
from phase2.storage import Audit, Claims, append_jsonl, utcnow, file_lock, digest


class Kubectl:
    def __init__(self, context):
        if not context or not isinstance(context, str):
            raise ValueError('explicit kube_context is required')
        self.context = context

    def run(self, args, timeout=30):
        done = subprocess.run(['kubectl', '--context', self.context, *args],
                              capture_output=True, text=True, timeout=timeout, check=False)
        if done.returncode:
            raise RuntimeError('kubectl operation failed (exit %s)' % done.returncode)
        return done.stdout.strip()

    def get(self, kind, name, namespace):
        return json.loads(self.run(['-n', namespace, 'get', kind, name, '-o', 'json']))

    def pods(self, namespace):
        return json.loads(self.run(['-n', namespace, 'get', 'pods', '-o', 'json']))['items']

    def scale(self, namespace, deployment, replicas, resource_version, current_replicas):
        if not resource_version:
            raise ValueError('deployment_resource_version_required')
        self.run(['-n', namespace, 'scale', 'deployment', deployment,
                  '--replicas='+str(replicas), '--resource-version='+resource_version,
                  '--current-replicas='+str(current_replicas)])


def owner(obj, kind):
    refs = [r for r in obj.get('metadata', {}).get('ownerReferences', [])
            if r.get('kind') == kind and r.get('controller') is True]
    if len(refs) != 1:
        raise ValueError('ambiguous_workload_owner')
    return refs[0]


def verify_controls(deployment):
    spec = deployment.get('spec', {}).get('template', {}).get('spec', {})
    pod_sc = spec.get('securityContext', {})
    issues = []
    if pod_sc.get('runAsNonRoot') is not True or pod_sc.get('runAsUser') == 0:
        issues.append('runAsNonRoot')
    if pod_sc.get('seccompProfile', {}).get('type') != 'RuntimeDefault':
        issues.append('seccompProfile')
    if spec.get('hostNetwork') or spec.get('hostPID') or spec.get('hostIPC'):
        issues.append('host namespaces')
    if any('hostPath' in v for v in spec.get('volumes', [])):
        issues.append('hostPath')
    containers = spec.get('containers', [])
    if not containers:
        issues.append('no containers')
    for c in containers + spec.get('initContainers', []) + spec.get('ephemeralContainers', []):
        sc = c.get('securityContext', {})
        if sc.get('runAsNonRoot') is False or sc.get('runAsUser') == 0:
            issues.append(c.get('name', '?') + ':root_override')
        if sc.get('allowPrivilegeEscalation') is not False or sc.get('privileged', False):
            issues.append(c.get('name', '?') + ':privilege')
        if sc.get('readOnlyRootFilesystem') is not True:
            issues.append(c.get('name', '?') + ':rootfs')
        if sc.get('capabilities', {}).get('drop') != ['ALL'] or sc.get('capabilities', {}).get('add'):
            issues.append(c.get('name', '?') + ':capabilities')
        limits = c.get('resources', {}).get('limits', {})
        if not limits.get('cpu') or not limits.get('memory'):
            issues.append(c.get('name', '?') + ':limits')
    if issues:
        raise ValueError('security_controls_failed:' + ','.join(issues))
    return True


class Engine:
    def __init__(self, root, policy, cluster=None):
        self.root = Path(root)
        self.policy = policy
        self.audit = Audit(root)
        self.claims = Claims(root)
        self.cluster = cluster

    def identify(self, event):
        matches = [w for w in self.policy['workloads']
                   if w['namespace'] == event['namespace']]
        if len(matches) != 1:
            raise ValueError('unknown_or_ambiguous_namespace')
        w = matches[0]
        pod = self.cluster.get('pod', event['pod'], w['namespace'])
        uid = pod['metadata']['uid']
        # UID is mandatory for a destructive action. Runtime metadata must
        # be supplied by Falco/Kubernetes enrichment, not guessed by name.
        if not event.get('pod_uid') or event['pod_uid'] != uid:
            raise ValueError('pod_uid_missing_or_mismatch')
        rs_ref = owner(pod, 'ReplicaSet')
        rs = self.cluster.get('replicaset', rs_ref['name'], w['namespace'])
        if rs['metadata']['uid'] != rs_ref['uid']:
            raise ValueError('replicaset_uid_mismatch')
        dep_ref = owner(rs, 'Deployment')
        if dep_ref['name'] != w['deployment']:
            raise ValueError('deployment_not_allowlisted')
        dep = self.cluster.get('deployment', w['deployment'], w['namespace'])
        if dep['metadata']['uid'] != dep_ref['uid']:
            raise ValueError('deployment_uid_mismatch')
        if dep['spec'].get('replicas') != 1:
            raise ValueError('response_requires_single_replica')
        verify_controls(dep)
        verify_controls({'spec': {'template': {'spec': pod.get('spec', {})}}})
        if pod['metadata'].get('deletionTimestamp') is not None:
            raise ValueError('target_pod_is_terminating')
        containers = dep['spec']['template']['spec']['containers']
        target = [c for c in containers if c['name'] == w['container']]
        if len(target) != 1 or event.get('container') != w['container']:
            raise ValueError('container_identity_mismatch')
        if self.policy.get('require_digest_for_enforcement', True):
            if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}', target[0]['image']):
                raise ValueError('deployment_image_must_be_digest_pinned')
        actual = [c for c in pod.get('spec', {}).get('containers', []) if c.get('name') == w['container']]
        if len(actual) != 1 or actual[0].get('image') != target[0]['image']:
            raise ValueError('actual_pod_image_mismatch')
        from phase2.collector import full_id
        identifier = full_id(event.get('container_id'))
        live_status = [c for c in pod.get('status', {}).get('containerStatuses', []) if c.get('name') == w['container']]
        if len(live_status) != 1 or full_id(live_status[0].get('containerID')) != identifier:
            raise ValueError('live_container_id_mismatch')
        started = live_status[0].get('state', {}).get('running', {}).get('startedAt')
        if not started or parse_time(event['time']) < parse_time(started):
            raise ValueError('event_does_not_match_current_container_lifetime')
        if not dep['metadata'].get('resourceVersion'):

            raise ValueError('deployment_resource_version_required')
        return w, pod, dep, rs_ref['uid']

    def process(self, raw, enforce=False):
        if not enforce:
            return self._process(raw, False)
        event = normalize(raw)
        # One writer per namespace across processes. Never steal an abandoned
        # lock: a prior response may already have changed cluster state.
        key = digest({'namespace': event['namespace']})
        with file_lock(self.root / ('response-' + key), timeout=3):
            return self._process(raw, True)

    def _process(self, raw, enforce=False):
        started = time.monotonic()
        event = normalize(raw)
        validate_fresh(event, max_age=self.policy.get('max_event_age_seconds', 120),
                       future_skew=self.policy.get('future_skew_seconds', 10))
        scopes = [w for w in self.policy['workloads'] if w['namespace'] == event['namespace']]
        if len(scopes) != 1:
            raise ValueError('unknown_or_ambiguous_namespace')
        record = {'event_id': event['event_id'], 'time': utcnow(),
                  'event_time': event['time'], 'severity': event['severity'],
                  'event_rule': event['rule'], 'namespace': event['namespace'],
                  'pod': event['pod'], 'dry_run': not enforce, 'steps': []}
        if event['severity'] == 'WARNING':
            record['result'] = 'observed_only'
        elif not enforce:
            record['result'] = 'dry_run_planned'
            record['note'] = 'No cluster access or effects. Identity and replacement remain unverified.'
        else:
            if os.environ.get('SCS_ENABLE_ENFORCEMENT') != '1':
                raise ValueError('live_enforcement_disabled')
            if not self.cluster:
                self.cluster = Kubectl(self.policy.get('kube_context'))
            w, old_pod, dep, rs_uid = self.identify(event)
            # Dry-run and observation do not consume the enforcement claim.
            if not self.claims.claim(event['event_id']):
                return dict(record, result='duplicate_ignored')
            old_uid = old_pod['metadata']['uid']
            record['old_pod_uid'] = old_uid
            record['deployment_uid'] = dep['metadata']['uid']
            self.audit.append('response', 'local-policy-engine', w, 'begin', 'processing', event['event_id'])
            try:
                validate_fresh(event, max_age=self.policy.get('max_event_age_seconds', 120),
                               future_skew=self.policy.get('future_skew_seconds', 10))
                self.cluster.scale(w['namespace'], w['deployment'], 0,
                                   dep['metadata']['resourceVersion'], 1)
                record['steps'].append({'action': 'scale_to_zero', 'time': utcnow()})
                deadline = time.monotonic() + 60
                while any(owner_uid(p) == rs_uid for p in self.cluster.pods(w['namespace'])):
                    if time.monotonic() > deadline:
                        raise TimeoutError('old_workload_termination_timeout')
                    time.sleep(.5)
                # Refuse recovery if someone changed the deployment spec or
                # ownership while the action was in progress.
                stopped = self.cluster.get('deployment', w['deployment'], w['namespace'])
                if (stopped['metadata']['uid'] != dep['metadata']['uid'] or
                        stopped['spec']['template'] != dep['spec']['template'] or
                        stopped['spec'].get('replicas') != 0):
                    raise ValueError('deployment_changed_during_response')
                self.cluster.scale(w['namespace'], w['deployment'], 1,
                                   stopped['metadata'].get('resourceVersion'), 0)
                self.cluster.run(['-n', w['namespace'], 'rollout', 'status',
                                  'deployment/'+w['deployment'], '--timeout=120s'], timeout=130)
                new_dep = self.cluster.get('deployment', w['deployment'], w['namespace'])
                verify_controls(new_dep)
                if (new_dep['metadata']['uid'] != dep['metadata']['uid'] or
                        new_dep['spec']['template'] != dep['spec']['template']):
                    raise ValueError('replacement_spec_changed')
                candidates = [p for p in self.cluster.pods(w['namespace'])
                              if owner_uid(p) == rs_uid and p['metadata']['uid'] != old_uid
                              and p.get('metadata', {}).get('deletionTimestamp') is None
                              and any(c.get('type') == 'Ready' and c.get('status') == 'True'
                                      for c in p.get('status', {}).get('conditions', []))]
                if len(candidates) != 1:
                    raise ValueError('fresh_ready_replacement_not_proven')
                verify_controls({'spec': {'template': {'spec': candidates[0].get('spec', {})}}})
                expected_images = {c['name']: c['image'] for c in dep['spec']['template']['spec']['containers']}
                actual_images = {c['name']: c['image'] for c in candidates[0].get('spec', {}).get('containers', [])}
                if actual_images != expected_images:
                    raise ValueError('replacement_pod_images_changed')
                # Direct pod health proxy avoids accidentally checking the old
                # service backend or an unrelated localhost Flask process.
                health = self.cluster.run(['get', '--raw', '/api/v1/namespaces/'+w['namespace']+
                                           '/pods/'+candidates[0]['metadata']['name']+':5000/proxy/health'])
                if json.loads(health).get('status') != 'healthy':
                    raise ValueError('replacement_health_failed')
                record['new_pod_uid'] = candidates[0]['metadata']['uid']
                record['result'] = 'response_complete'
            except (OSError, subprocess.SubprocessError, ValueError, RuntimeError, KeyError) as exc:
                record['result'] = 'response_failed'
                record['error'] = type(exc).__name__ + ':' + str(exc)[:200]
                record['recovery'] = 'Inspect the pinned workload and incident before restoring replicas. No automatic retry.'
        record['duration_seconds'] = round(time.monotonic() - started, 6)
        append_jsonl(self.root / 'incidents.jsonl', record)
        self.audit.append('response', 'local-policy-engine', {'namespace': event['namespace'], 'pod': event['pod']},
                          'enforce' if enforce else 'evaluate', record['result'], event['event_id'])
        if enforce and record['result'] != 'observed_only':
            self.claims.finish(event['event_id'], record['result'])
        return record


def owner_uid(pod):
    try:
        return owner(pod, 'ReplicaSet')['uid']
    except (ValueError, KeyError):
        return None
