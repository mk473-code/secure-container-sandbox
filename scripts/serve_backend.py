"""Local management backend entry point for persistent startup.

Binds to loopback only. Host/port are configurable via environment variables
so the startup orchestrator can avoid port conflicts without changing code.

Loads protected local env files (if present) before importing the app so SMTP
and other operator-configured settings persist across restarts. Values already
present in the process environment are not overwritten.
"""

import os
import sys
from pathlib import Path


def _load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key or key in os.environ:
            continue
        os.environ[key] = value.strip()


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
for candidate in (
    ROOT / "monitoring" / "phase2" / "email.env",
    ROOT / "monitoring" / "phase2" / "smtp.env",
    ROOT / "monitoring" / "r2" / "r2.env",
):
    _load_env_file(candidate)

from app.app import app  # noqa: E402

HOST = os.getenv("SCS_BIND_HOST", "127.0.0.1")
PORT = int(os.getenv("SCS_BIND_PORT", "5001"))

if __name__ == "__main__":
    app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)
