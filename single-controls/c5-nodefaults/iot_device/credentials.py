"""Default-credential removal (C5).

The reference build ships two accounts whose passwords are known defaults
(`admin:admin`, `operator:operator123`).  This control refuses to run with a
guessable default: any account still holding one of the known default values
is rotated to a random passphrase at startup, and the new value is written to
a 0600 file next to the database so the operator can retrieve it once.

Nothing else changes.  Passwords are still stored in plaintext (that weakness
is C2's target, not this one), there is no throttling or lockout (C3), and the
login view and routes are untouched.  Do not reuse this code outside the
isolated lab.
"""

import os
import secrets
from pathlib import Path

from flask import current_app

from .db import get_db

# Values the reference build seeds or that a stock install would ship with.
DEFAULT_PASSWORDS = frozenset(
    {
        "admin",
        "operator123",
        "password",
        "admin123",
        "operator",
        "123456",
        "raspberry",
    }
)

CREDENTIALS_FILENAME = "initial-credentials"


def credentials_path(db_path: str) -> Path:
    """Sidecar file next to the database; 0600, app-owned."""
    return Path(db_path).with_name(CREDENTIALS_FILENAME)


def enforce(db_path: str) -> int:
    """Rotate any account still holding a known default password.

    Returns the number of rows rotated.  Idempotent: once every row holds a
    non-default value nothing is touched, so an operator-changed password
    survives restarts.  Raises on a write failure -- the service must not keep
    serving with a known default.
    """
    db = get_db()
    rows = db.execute("SELECT id, username, password FROM users").fetchall()

    rotated: list[tuple[str, str]] = []
    for row in rows:
        stored = row["password"] or ""
        if stored in DEFAULT_PASSWORDS:
            new = secrets.token_urlsafe(18)
            db.execute(
                "UPDATE users SET password = ? WHERE id = ?", (new, row["id"])
            )
            rotated.append((row["username"], new))

    if rotated:
        db.commit()
        path = credentials_path(db_path)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            for username, password in rotated:
                fh.write(f"{username}:{password}\n")
            fh.flush()
            os.fsync(fh.fileno())
        current_app.logger.warning(
            "C5: rotated %d default credential(s); generated values in %s",
            len(rotated),
            path,
        )

    return len(rotated)
