#!/usr/bin/env python3
"""Publish sanitized authoritative recovery status for the unprivileged dashboard/API.

Reads root-owned transaction records and writes a sanitized JSON summary to
SCS_RECOVERY_STATUS_FILE. No signing keys or privileged request files are copied.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from monitoring.recovery_status import publish_recovery_status


def main() -> int:
    payload = publish_recovery_status()
    print(json.dumps({'ok': True, 'published': payload.get('count', 0), 'source': payload.get('source')}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
