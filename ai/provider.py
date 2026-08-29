"""Provider abstraction for the AI analysis layer (ai/providers).

The analysis engine depends only on the ``Provider`` interface so it is
agnostic to whether analysis comes from a local model, a cloud model, or
the deterministic rule-based fallback.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class Provider(ABC):
    """Abstract interface for an analysis provider.

    Implementations are deliberately limited to turning a prompt string
    into an analysis string. They have no access to kubectl, the cluster,
    or any mutation APIs — the AI layer is strictly read-only and
    advisory.
    """

    name: str = "abstract"

    @abstractmethod
    def analyze(self, prompt: str) -> str:
        """Return a text analysis for the given prompt.

        Must raise on any failure so the orchestration layer can fall
        back to the rule-based provider.
        """
        raise NotImplementedError


__all__ = ["Provider"]
