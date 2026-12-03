#!/usr/bin/env python3
"""High-resolution (2 s) independent availability probe for the IIoT experiment.

Observer-hosted, out-of-band: writes only to the observer's own disk in a
dedicated directory (~/observer/data-2s/) so the existing 15 s series remains
untouched. One CSV row per probe attempt, daily file, millisecond UTC stamps.

Contract (Amendment 2026-12-02 (5)):
  * PROBE_INTERVAL=2.0 s, PROBE_TIMEOUT=1.5 s (censoring threshold tau=1.5 s).
  * latency_ms recorded only on successful probes (censoring-aware).
  * boot_id, uptime_s, and load1/5/15 recorded on every row.
  * NTP sync verified every 15 s; unsynced samples are skipped, never stamped.
"""
import csv
import datetime as dt
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

TARGET = os.environ.get("PROBE_TARGET", "http://192.168.100.236:8080/health")
INTERVAL = float(os.environ.get("PROBE_INTERVAL", "2.0"))
TIMEOUT = float(os.environ.get("PROBE_TIMEOUT", "1.5"))
OUTDIR = os.environ.get("PROBE_OUTDIR", "/home/ftxslyr_/observer/data-2s")
RUN_LABEL = os.environ.get("PROBE_RUN_LABEL", "baseline-t450-2s")
NTP_CHECK_EVERY = 15.0

FIELDS = [
    "ts_utc", "run_label", "probe_host", "boot_id", "uptime_s",
    "load1", "load5", "load15", "success", "latency_ms", "http_code", "err",
]

_stop = False


def _handle(signum, _frame):
    global _stop
    _stop = True


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return "unknown"


def clock_synced():
    try:
        out = subprocess.run(
            ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip() == "yes"
    except (OSError, subprocess.SubprocessError):
        return None


def uptime_s():
    try:
        with open("/proc/uptime", encoding="utf-8") as fh:
            return round(float(fh.read().split()[0]), 1)
    except (OSError, ValueError):
        return ""


def loads():
    try:
        one, five, fifteen = os.getloadavg()
        return round(one, 2), round(five, 2), round(fifteen, 2)
    except OSError:
        return "", "", ""


def now_utc_ms():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def probe():
    """Return (success, latency_ms, http_code, err)."""
    started = time.monotonic()
    try:
        req = urllib.request.Request(TARGET, method="GET")
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            body = resp.read(4096)
            code = resp.getcode()
        elapsed = (time.monotonic() - started) * 1000.0
        if code != 200:
            return 0, "", code, f"http_{code}"
        try:
            payload = json.loads(body.decode("utf-8", "replace"))
            if payload.get("status") != "ok":
                return 0, "", code, f"status_{payload.get('status')}"
        except (ValueError, AttributeError):
            return 0, "", code, "unparsable_body"
        return 1, round(elapsed, 3), code, ""
    except urllib.error.HTTPError as exc:
        return 0, "", exc.code, f"http_{exc.code}"
    except (socket.timeout, TimeoutError):
        return 0, "", "", "timeout"
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            return 0, "", "", "timeout"
        return 0, "", "", f"unreachable:{type(reason).__name__}"
    except Exception as exc:  # noqa: BLE001
        return 0, "", "", f"error:{type(exc).__name__}"


def writer_for(day_str):
    os.makedirs(OUTDIR, exist_ok=True)
    path = os.path.join(OUTDIR, f"probe-2s-{day_str}.csv")
    new = not os.path.exists(path) or os.path.getsize(path) == 0
    handle = open(path, "a", newline="", encoding="utf-8")
    writer = csv.DictWriter(handle, fieldnames=FIELDS)
    if new:
        writer.writeheader()
    return handle, writer


def main():
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    host = f"{socket.gethostname()}:{os.uname().machine}"
    bid = boot_id()

    handle = None
    writer = None
    current_day = None
    n = 0
    fails = 0
    skipped_unsynced = 0
    last_ntp_check = -NTP_CHECK_EVERY
    synced = True

    print(
        f"probe-2s loop: target={TARGET} interval={INTERVAL}s timeout={TIMEOUT}s "
        f"outdir={OUTDIR} label={RUN_LABEL}",
        flush=True,
    )

    while not _stop:
        tick = time.monotonic()

        if (tick - last_ntp_check) >= NTP_CHECK_EVERY:
            synced = clock_synced()
            last_ntp_check = tick

        if synced is False:
            skipped_unsynced += 1
            if skipped_unsynced % 30 == 1:
                print(
                    f"clock not NTP-synced; skipping sample (skipped={skipped_unsynced})",
                    flush=True,
                )
            while not _stop and (INTERVAL - (time.monotonic() - tick)) > 0:
                time.sleep(min(0.25, INTERVAL - (time.monotonic() - tick)))
            continue

        ts = now_utc_ms()
        day = ts[:10]
        if day != current_day:
            if handle:
                handle.close()
            handle, writer = writer_for(day)
            current_day = day

        success, latency, code, err = probe()
        l1, l5, l15 = loads()
        writer.writerow({
            "ts_utc": ts,
            "run_label": RUN_LABEL,
            "probe_host": host,
            "boot_id": bid,
            "uptime_s": uptime_s(),
            "load1": l1, "load5": l5, "load15": l15,
            "success": success,
            "latency_ms": latency,
            "http_code": code,
            "err": err,
        })
        handle.flush()

        n += 1
        fails += 0 if success else 1
        if n % 150 == 0:
            os.fsync(handle.fileno())
            print(
                f"{ts} n={n} fails={fails} last={success and latency or err}",
                flush=True,
            )

        sleep_for = INTERVAL - (time.monotonic() - tick)
        while sleep_for > 0 and not _stop:
            time.sleep(min(sleep_for, 0.25))
            sleep_for = INTERVAL - (time.monotonic() - tick)

    if handle:
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
    print(f"stopped after {n} probes ({fails} failed)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
