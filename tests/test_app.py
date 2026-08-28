"""
Automated tests for the Secure Container Sandbox Flask application.

These tests use Python's standard-library ``unittest`` framework to avoid
introducing unnecessary dependencies. Run with:

    PYTHONPATH=. python -m unittest discover -s tests -v

or simply:

    python -m unittest tests.test_app -v
"""

import unittest

from app.app import app


class AppTestCase(unittest.TestCase):
    """Tests for the root (/) and health (/health) endpoints."""

    def setUp(self):
        """Create a test client before each test."""
        self.client = app.test_client()
        self.client.testing = True

    def test_root_returns_success(self):
        """GET / should respond with HTTP 200."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_root_identifies_application(self):
        """GET / should identify the application as Secure Container Sandbox."""
        response = self.client.get("/")
        data = response.get_json()
        self.assertEqual(data["service"], "Secure Container Sandbox")

    def test_health_returns_success(self):
        """GET /health should respond with HTTP 200."""
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)

    def test_health_indicates_healthy(self):
        """GET /health should indicate the service is healthy."""
        response = self.client.get("/health")
        data = response.get_json()
        self.assertEqual(data["status"], "healthy")


if __name__ == "__main__":
    unittest.main()
