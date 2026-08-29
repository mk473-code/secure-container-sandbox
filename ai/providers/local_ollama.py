"""Local Ollama provider (ai/providers/local_ollama.py).

Calls Ollama's local HTTP API (``/api/generate``). Endpoint and model
are configurable via environment variables or constructor arguments.
No credentials are hardcoded; Ollama runs locally with no API key.

If Ollama is unreachable, times out, or returns an error, the provider
raises so the orchestration layer can fall back to the rule-based
provider. It NEVER touches the cluster and NEVER mutates anything.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from ai.provider import Provider

DEFAULT_ENDPOINT = "http://localhost:11434/api/generate"
DEFAULT_MODEL = "llama3.2:3b"
DEFAULT_TIMEOUT = 15  # seconds


class OllamaProvider(Provider):
    """Provider that calls a local Ollama server."""

    name = "ollama"

    def __init__(self, endpoint: str | None = None, model: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT):
        import os
        self.endpoint = endpoint or os.environ.get(
            "AI_OLLAMA_ENDPOINT", DEFAULT_ENDPOINT)
        self.model = model or os.environ.get("AI_OLLAMA_MODEL", DEFAULT_MODEL)
        self.timeout = timeout

    def analyze(self, prompt: str) -> str:
        """Request a completion from Ollama and return its text.

        Raises on any connection/timeout/HTTP error so the caller can
        fall back to the deterministic rule-based provider.
        """
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint, data=data,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8")
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise RuntimeError(f"Ollama unavailable at {self.endpoint}: {exc}")
        try:
            result = json.loads(body)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Ollama returned invalid JSON: {exc}")
        return str(result.get("response", "")).strip()


__all__ = ["OllamaProvider", "DEFAULT_ENDPOINT", "DEFAULT_MODEL"]
