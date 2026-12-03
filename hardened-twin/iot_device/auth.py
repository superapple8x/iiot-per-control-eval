"""Authentication helpers.

Passwords are stored as scrypt hashes (C2).  Throttling and lockout are still
absent (V3).  Do not reuse this code outside an isolated lab.
"""

from functools import wraps

from flask import jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db

_HASH_PREFIXES = ("scrypt:", "pbkdf2:")


def _is_hash(value: str) -> bool:
    return value.startswith(_HASH_PREFIXES)


def verify_login(username: str, password: str):
    """Return the user row on success, else None."""
    row = (
        get_db()
        .execute("SELECT * FROM users WHERE username = ?", (username,))
        .fetchone()
    )
    if row is None:
        return None
    stored = row["password"] or ""
    if _is_hash(stored):
        return row if check_password_hash(stored, password) else None
    # Legacy plaintext row; startup migrates these.
    return row if stored == password else None


def migrate_plaintext_passwords() -> int:
    """Hash any row still storing a plaintext password. Returns rows changed."""
    db = get_db()
    rows = db.execute("SELECT id, password FROM users").fetchall()
    changed = 0
    for row in rows:
        value = row["password"] or ""
        if value and not _is_hash(value):
            db.execute(
                "UPDATE users SET password = ? WHERE id = ?",
                (generate_password_hash(value), row["id"]),
            )
            changed += 1
    if changed:
        db.commit()
    return changed


def login_user(row) -> None:
    session.permanent = True
    session["user"] = row["username"]
    session["role"] = row["role"]


def logout_user() -> None:
    session.clear()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "authentication required"}), 401
            return redirect(url_for("routes.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "authentication required"}), 401
            return redirect(url_for("routes.login", next=request.path))
        if session.get("role") != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"ok": False, "error": "forbidden"}), 403
            return "Forbidden", 403
        return view(*args, **kwargs)

    return wrapped
