"""Synchronizer-token CSRF protection (C4 / CWE-352)."""

import hmac
import secrets

from flask import abort, jsonify, request, session

CSRF_SESSION_KEY = "_csrf_token"
PROTECTED_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})


def get_csrf_token() -> str:
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def validate_csrf() -> None:
    """Require a valid synchronizer token on authenticated state-changing calls."""
    if request.method not in PROTECTED_METHODS:
        return
    # Protect all authenticated state-changing endpoints (/diagnostics, /api/control, etc.).
    # Unauthenticated POST /login is protected by C3 lockout + C5 non-default credentials
    # and SameSite=Lax cookies so brute-force/validation tools get standard 401 semantics.
    if request.path == "/login" and "user" not in session:
        return
    expected = session.get(CSRF_SESSION_KEY)
    supplied = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or ""
    )
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        if request.path.startswith("/api/"):
            abort(403, description="invalid csrf token")
        abort(403, description="invalid csrf token")
