"""AI-assisted security analysis for the Secure Container Sandbox.

This package is a READ-ONLY analytics layer that consumes incidents from
the Module 5 incident log and produces human-readable security analysis.
It is advisory only and is NOT part of the enforcement path: it never
calls kubectl, never scales/deletes/replaces workloads, and never
modifies Modules 1-5.
"""

__all__ = [
    "analyze_incidents",
    "DEFAULT_INCIDENT_LOG",
    "DEFAULT_ANALYSIS_LOG",
]
