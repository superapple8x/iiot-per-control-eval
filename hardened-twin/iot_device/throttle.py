"""Per-source-IP failed-login throttle (C3).

The vulnerable baseline (V3) accepts an unlimited number of login attempts.
This control records failures per source address and locks that address for
``LOCK_S`` seconds once ``MAX_FAILS`` failures land inside ``WINDOW_S``.

The parameters deliberately mirror detection rule R2 (five ``login_fail``
rows from one source IP within 30 s), so the control enforces the predicate
the detector already reports.  The window is kept shorter than the 300 s
guard gap between measured runs so state cannot leak across repetitions.

Locked attempts must stay indistinguishable from a wrong password: the route
returns the same 401 login page and message, no ``429`` and no artificial
delay.  A different response would act as an oracle and would also make the
frozen hydra suite log the lock page as a *found credential*.

Do not reuse this code outside the isolated lab.
"""

import time

from .db import get_db

WINDOW_S = 30.0
MAX_FAILS = 5
LOCK_S = 60.0


def locked(ip: str) -> bool:
    """True while this source address is inside its lockout window."""
    row = (
        get_db()
        .execute("SELECT locked_until FROM login_throttle WHERE ip = ?", (ip,))
        .fetchone()
    )
    return bool(row is not None and row["locked_until"] > time.time())


def failure(ip: str) -> bool:
    """Record one failed attempt; return True when this attempt trips the lock."""
    now = time.time()
    db = get_db()
    row = db.execute(
        "SELECT fails, first_ts FROM login_throttle WHERE ip = ?", (ip,)
    ).fetchone()

    if row is None or now - row["first_ts"] > WINDOW_S:
        fails, first_ts = 1, now
    else:
        fails, first_ts = int(row["fails"]) + 1, float(row["first_ts"])

    locked_until = now + LOCK_S if fails >= MAX_FAILS else 0.0
    db.execute(
        "INSERT INTO login_throttle (ip, fails, first_ts, locked_until)"
        " VALUES (?, ?, ?, ?)"
        " ON CONFLICT(ip) DO UPDATE SET"
        "   fails = excluded.fails,"
        "   first_ts = excluded.first_ts,"
        "   locked_until = excluded.locked_until",
        (ip, fails, first_ts, locked_until),
    )
    db.commit()
    return locked_until > 0


def success(ip: str) -> None:
    """Clear the failure counter for this address after a valid login."""
    db = get_db()
    db.execute("DELETE FROM login_throttle WHERE ip = ?", (ip,))
    db.commit()
