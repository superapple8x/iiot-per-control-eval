"""Default-credential removal + scrypt hashing (C5 + C2 combined).

Refuses to serve with any known default password whether stored as plaintext
or as a scrypt/pbkdf2 hash. Rotated passwords are stored as scrypt hashes in
SQLite and written once to a 0600 sidecar file next to the database.
"""

import os
import secrets
from pathlib import Path

from flask import current_app
from werkzeug.security import check_password_hash, generate_password_hash

from .auth import _is_hash
from .db import get_db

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


def _matches_default(stored: str) -> bool:
    if not stored:
        return True
    if _is_hash(stored):
        return any(check_password_hash(stored, cand) for cand in DEFAULT_PASSWORDS)
    return stored in DEFAULT_PASSWORDS


def enforce(db_path: str) -> int:
    """Rotate any account still holding a known default password (hashed)."""
    db = get_db()
    rows = db.execute("SELECT id, username, password FROM users").fetchall()

    rotated: list[tuple[str, str]] = []
    for row in rows:
        stored = row["password"] or ""
        if _matches_default(stored):
            new_plain = secrets.token_urlsafe(18)
            new_hash = generate_password_hash(new_plain)
            db.execute(
                "UPDATE users SET password = ? WHERE id = ?",
                (new_hash, row["id"]),
            )
            rotated.append((row["username"], new_plain))

    if rotated:
        db.commit()
        path = credentials_path(db_path)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for username, password in rotated:
                fh.write(f"{username}:{password}\n")
            fh.flush()
            os.fsync(fh.fileno())
        current_app.logger.warning(
            "C5+C2: rotated %d default credential(s) to hashed random values; "
            "initial values in %s",
            len(rotated),
            path,
        )

    return len(rotated)
