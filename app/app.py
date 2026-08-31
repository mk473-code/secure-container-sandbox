"""
Secure Container Sandbox - Application Entry Point

Minimal Flask application serving as the foundation for Module 1
(Containerization). It exposes a small set of HTTP endpoints that are
packaged into a clean, non-root Docker image.

Subsequent modules (vulnerability scanning, Kubernetes deployment,
runtime monitoring, automated response, and AI-assisted analysis)
are added in later phases.
"""

from pathlib import Path
import sys

# Ensure the project root is importable when this file is executed directly
# (e.g. `python app/app.py`), so the package-relative import below resolves.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from flask import Flask, jsonify

import app.api as api_module


def create_app():
    """Application factory used by the WSGI entry point."""
    app = Flask(__name__)

    @app.get("/")
    def index():
        """Root endpoint returning a lightweight service description."""
        return jsonify(
            {
                "service": "Secure Container Sandbox",
                "status": "running",
                "phase": "Module 1 - Containerization",
            }
        )

    @app.get("/health")
    def health():
        """Liveness probe endpoint consumed by container orchestrators."""
        return jsonify({"status": "healthy"}), 200

    # Read-only dashboard API (Phase 1) — see app/api.py. This adds the
    # /api/* read-only endpoints without modifying any security module.
    api_module.register_api(app)

    return app


# WSGI entry point. The Flask development server is used for local
# testing; a production WSGI server (e.g. Gunicorn) can be introduced
# in a later phase without code changes.
app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

