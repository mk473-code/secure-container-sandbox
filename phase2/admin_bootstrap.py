"""Interactive bootstrap CLI for the first Phase 2 administrator.

Usage::

    python -m phase2.admin_bootstrap

Credentials are never accepted as command-line arguments (they would leak into
shell history and process listings).  The password is read with ``getpass`` so
it is not echoed.  On success the only secret printed is the one-time TOTP
setup secret; it is not persisted anywhere in plaintext.
"""

from __future__ import annotations

import getpass
import sys
from typing import Optional, Sequence

from .auth import AuthStore, validate_email, validate_username


def _read_credentials() -> tuple[str, str, str]:
    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip().lower()
    if not validate_username(username):
        raise ValueError("invalid_username")
    if not validate_email(email):
        raise ValueError("invalid_email")
    password = getpass.getpass("New admin password (min 12 chars, letters and digits): ")
    confirmation = getpass.getpass("Repeat password: ")
    if password != confirmation:
        raise ValueError("passwords_do_not_match")
    return username, email, password


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        # Never accept credentials (or anything else) as CLI arguments.
        sys.stderr.write(
            "This command takes no arguments. Run it interactively to create an admin.\n"
        )
        return 2

    try:
        username, email, password = _read_credentials()
        store = AuthStore()
        user, totp_secret = store.create_admin(username, email, password)
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write("Bootstrap cancelled.\n")
        return 1
    except ValueError as exc:
        sys.stderr.write("Could not create admin: {}\n".format(exc))
        return 1

    # Only the one-time TOTP secret is displayed.  The password, its hash,
    # recovery codes and encryption key are never printed.
    print("Admin '{}' created (id {}, role admin, status active).".format(
        user["username"], user["id"]
    ))
    print("TOTP setup secret: {}".format(totp_secret))
    print("Store it offline: it is displayed only once.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
