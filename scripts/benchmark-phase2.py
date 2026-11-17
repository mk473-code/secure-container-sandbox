"""Repeatable local API benchmark. Not an attack/detection accuracy claim."""
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time
import tracemalloc
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.app import create_app

with tempfile.TemporaryDirectory() as root:
    os.environ['SCS_DATA_DIR'] = root
    # Benchmark-only in-process token, never a deployable credential.
    os.environ['SCS_ANALYST_TOKEN'] = 'benchmark-only-not-a-deployment-secret'
    os.environ['SCS_RATE_LIMIT_ENABLED'] = '0'
    client = create_app().test_client()
    headers = {'Authorization': 'Bearer '+os.environ['SCS_ANALYST_TOKEN']}
    timings = []
    tracemalloc.start()
    cpu = time.process_time()
    for _ in range(100):
        start = time.perf_counter()
        response = client.get('/api/v2/overview', headers=headers)
        assert response.status_code == 200
        timings.append((time.perf_counter()-start)*1000)
    _, peak = tracemalloc.get_traced_memory()
    result = {'conditions': 'Linux Python Flask in-process test client, 100 sequential empty-state GET /api/v2/overview, rate limiting disabled',
              'requests': 100, 'median_ms': statistics.median(timings),
              'p95_ms': sorted(timings)[94], 'cpu_seconds': time.process_time()-cpu,
              'python_peak_allocated_bytes': peak,
              'storage_bytes': sum(p.stat().st_size for p in Path(root).rglob('*') if p.is_file()),
              'live_detection_accuracy': None, 'false_positive_rate': None,
              'limitations': 'No real network, concurrent users, Docker, Falco, Kubernetes or AWS. Not laptop memory usage or end-to-end detection latency.'}
    print(json.dumps(result, indent=2))
