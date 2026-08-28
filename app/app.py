"""
Secure Container Sandbox - Application Entry Point

Minimal Flask application serving as the foundation for Module 1
(Containerization). It exposes a small set of HTTP endpoints that are
packaged into a clean, non-root Docker image.

Subsequent modules (vulnerability scanning, Kubernetes deployment,
runtime monitoring, automated response, and AI-assisted analysis)
are added in later phases.
"""

from flask import Flask, jsonify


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

    return app


# WSGI entry point. The Flask development server is used for local
# testing; a production WSGI server (e.g. Gunicorn) can be introduced
# in a later phase without code changes.
app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

