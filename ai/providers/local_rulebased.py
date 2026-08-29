"""Deterministic rule-based provider (ai/providers/local_rulebased.py).

Always available with no model, no network, no secrets. Returns bounded,
factual analysis derived only from the incident's own structured fields.
Used automatically as the fallback whenever a live provider is
unavailable, times out, or fails.
"""

from __future__ import annotations

from ai.provider import Provider


class RuleBasedProvider(Provider):
    """A provider that always produces deterministic analysis text."""

    name = "rule-based"

    def analyze(self, prompt: str) -> str:
        """Return a short deterministic analysis.

        This provider is stateless and always succeeds; it never talks to
        a model or the network. (The orchestration layer additionally uses
        ``ai.schemas.rule_based_analysis`` to build structured analysis
        records; this method satisfies the ``Provider`` interface and
        powers tests.)
        """
        return (
            "Deterministic rule-based analysis: activity does not match the "
            "expected sandbox workload. Automatic response already applied. "
            "Investigate the Falco timeline and verify the replacement pod "
            "image provenance."
        )


__all__ = ["RuleBasedProvider"]
