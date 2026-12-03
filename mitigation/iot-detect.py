#!/usr/bin/env python3
"""Out-of-band detector for the IIoT mitigation scenario.

Reads the target's events table read-only once per second and appends
detections to an append-only JSONL log. It never writes to the application
database and never touches the service.

Rules (fixed before the first measured repetition):
  R1  command-injection attempt: a `diagnostics` row whose detail contains a
      shell metacharacter. This is the primary detection used for MTTD.
  R2  credential burst: five or more `login_fail` rows from one source IP
      within a 30 s window. Reported descriptively; not used for MTTD because
      the attack suite's retries inflate this count.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

DB_PATH = os.environ.get("IOT_DB", "/var/lib/iot-device/iot.db")
LOG_PATH = os.environ.get("DETECT_LOG", "/var/log/iot-detector/detections.jsonl")
STATE_PATH = os.environ.get("DETECT_STATE", "/var/lib/iot-detector/last_id")
POLL_SECONDS = float(os.environ.get("DETECT_POLL", "1.0"))

META = re.compile(r"[;&|`$<>]")
BURST_WINDOW = 30.0
BURST_COUNT = 5


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_last_id() -> int:
    try:
        with open(STATE_PATH) as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return -1


def save_last_id(last_id: int) -> None:
    tmp = STATE_PATH + ".tmp"
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    with open(tmp, "w") as fh:
        fh.write(str(last_id))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, STATE_PATH)


def emit(rule: str, row: sqlite3.Row, extra: dict | None = None) -> None:
    record = {
        "detected_utc": utc_now(),
        "rule": rule,
        "event_id": row["id"],
        "event_ts": row["ts"],
        "action": row["action"],
        "source_ip": row["source_ip"],
        "detail": (row["detail"] or "")[:300],
    }
    if extra:
        record.update(extra)
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "a") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    print(json.dumps(record, sort_keys=True), flush=True)


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    return conn


def main() -> int:
    last_id = load_last_id()
    try:
        with connect() as conn:
            sequence = conn.execute(
                "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='events'), 0)"
            ).fetchone()[0]
    except sqlite3.Error as exc:
        print(f"startup: cannot read sequence: {exc}", file=sys.stderr)
        sequence = 0
    # A restore replaces the database and rewinds the sequence; a stale position
    # would then sit ahead of every new row and silently miss all of them.
    if last_id < 0 or last_id > sequence:
        last_id = sequence
        save_last_id(last_id)

    failures: dict[str, deque[float]] = defaultdict(deque)
    print(f"detector start {utc_now()} last_id={last_id}", flush=True)

    while True:
        try:
            with connect() as conn:
                rows = conn.execute(
                    "SELECT id, ts, action, source_ip, detail FROM events"
                    " WHERE id > ? ORDER BY id",
                    (last_id,),
                ).fetchall()
            for row in rows:
                last_id = row["id"]
                detail = row["detail"] or ""
                if row["action"] == "diagnostics" and META.search(detail):
                    emit("R1", row)
                elif row["action"] == "login_fail":
                    now = time.monotonic()
                    window = failures[row["source_ip"] or "?"]
                    window.append(now)
                    while window and now - window[0] > BURST_WINDOW:
                        window.popleft()
                    if len(window) == BURST_COUNT:
                        emit("R2", row, {"window_seconds": BURST_WINDOW,
                                         "window_count": len(window)})
            if rows:
                save_last_id(last_id)
        except sqlite3.Error as exc:
            print(f"{utc_now()} read error: {exc}", file=sys.stderr)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())
