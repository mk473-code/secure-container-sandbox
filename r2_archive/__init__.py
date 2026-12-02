"""Cloudflare R2 evidence mirror for the Secure Container Sandbox.

This package adds an *optional*, local-first mirror of security evidence to
a private Cloudflare R2 bucket. The local filesystem remains the source of
truth: nothing here deletes, moves, or rewrites local evidence.

Design boundaries
-----------------
* No AWS SDK, account, IAM, or region is used. Cloudflare R2 is reached
  through its S3-compatible API with the maintained MinIO Python SDK.
* Importing this package performs no network I/O and requires no
  credentials. Every network operation is explicit (CLI, scheduler or a
  bearer-token authenticated API call).
* Credentials are read from the process environment or a gitignored local
  file and are never logged, returned by the API, or written to Git.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "1.0.0"
