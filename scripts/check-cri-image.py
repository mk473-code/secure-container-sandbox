"""Read one existing Kind container's CRI image fields without disclosing inspect data.

No files are written. No cluster/workload mutations, simulations or raw error/body
output. This diagnostic invokes only docker exec NODE crictl inspect ID.
"""
import argparse
import json
import os
import re
import subprocess

ANNOTATIONS = ('io.kubernetes.cri.image-name', 'io.kubernetes.cri-o.Image', 'io.kubernetes.cri-o.ImageName')


def image_value(value):
    if not isinstance(value, str) or len(value) > 300:
        return None
    return value if re.fullmatch(r'[A-Za-z0-9._/:@-]+', value) else '[non-image value omitted]'


def summarize(payload, expected_id):
    status = payload.get('status') or {}
    if status.get('id') != expected_id:
        raise ValueError('CRI container identity mismatch')
    info = payload.get('info') or {}
    if isinstance(info, str):
        info = json.loads(info)
    annotations = (info.get('runtimeSpec') or {}).get('annotations') or {}
    image = status.get('image') or {}
    fallback = next((annotations[k] for k in ANNOTATIONS if k in annotations), None)
    raw = image.get('image', '')
    effective = fallback if (not raw or raw.startswith('sha256')) and fallback is not None else raw
    return {'container_id_matches': True, 'status_image': image_value(raw),
            'user_specified_image': image_value(image.get('userSpecifiedImage')),
            'legacy_fallback_present': fallback is not None,
            'plugin_0_7_6_image_candidate': image_value(effective),
            'candidate_matches_existing_image_substring_rule': isinstance(effective, str) and 'secure-container-sandbox' in effective,
            'limitation': 'Models pinned plugin image selection only. Not proof of live Falco cache, event capture or detection.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--node', required=True, choices=('scs-worker', 'scs-control-plane'))
    parser.add_argument('--container-id', required=True)
    args = parser.parse_args()
    if not re.fullmatch('[a-f0-9]{64}', args.container_id):
        parser.error('full 64-hex container ID required')
    env = dict(os.environ, MSYS_NO_PATHCONV='1')
    try:
        run = subprocess.run(['docker', 'exec', args.node, 'crictl', 'inspect', args.container_id],
                             capture_output=True, timeout=20, env=env)
        if run.returncode:
            print(json.dumps({'error': 'read_failed', 'exit_code': run.returncode, 'raw_details': 'omitted; may contain private data'}))
            return 1
        if len(run.stdout) > 2 * 1024 * 1024:
            raise ValueError('oversized CRI response')
        result = summarize(json.loads(run.stdout), args.container_id)
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, AttributeError, KeyError):
        print(json.dumps({'error': 'read_unverifiable', 'raw_details': 'omitted; no fallback inference'}))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
