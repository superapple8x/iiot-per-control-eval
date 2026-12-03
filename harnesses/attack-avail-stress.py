#!/usr/bin/env python3
"""Frozen Series B availability-stress workload (bounded 30 s LAN HTTP burst).

Reversible, non-destructive HTTP concurrency burst against the in-scope Pi 3B+
target (192.168.100.236:8080) to exercise the service axis (sampled availability,
censoring-aware p95, NRI, Delta-NRI, and bootstrap 95% CIs).

No persistence, no destructive payloads (no pkill). Stops strictly at DURATION s.
"""
import argparse
import concurrent.futures
import datetime as dt
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HOSTS = frozenset({"192.168.100.236", "192.168.100.90"})


def utc_ms() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def worker(base_url: str, deadline: float, timeout: float, stats: dict, lock: threading.Lock) -> None:
    login_url = f"{base_url}/login"
    home_url = f"{base_url}/"
    payload = urllib.parse.urlencode({"username": "stress", "password": "wrong"}).encode("utf-8")
    i = 0
    while time.monotonic() < deadline:
        url = login_url if (i % 2 == 0) else home_url
        req = urllib.request.Request(
            url,
            data=payload if (i % 2 == 0) else None,
            method="POST" if (i % 2 == 0) else "GET",
            headers={"Content-Type": "application/x-www-form-urlencoded"} if (i % 2 == 0) else {},
        )
        i += 1
        key = "errors"
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp.read(4096)
                code = resp.getcode()
            key = "ok" if 200 <= code < 400 else ("http_4xx" if 400 <= code < 500 else "http_5xx")
        except urllib.error.HTTPError as exc:
            key = "http_4xx" if 400 <= exc.code < 500 else "http_5xx"
        except (socket.timeout, TimeoutError):
            key = "timeouts"
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            key = "timeouts" if isinstance(reason, (socket.timeout, TimeoutError)) else "errors"
        except Exception:
            key = "errors"
        with lock:
            stats["requests_sent"] += 1
            stats[key] += 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Bounded LAN HTTP availability-stress burst")
    ap.add_argument("--target", default=os.environ.get("TARGET", "192.168.100.236"))
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--concurrency", type=int, default=24)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--out", default="")
    ap.add_argument("--yes", action="store_true", required=True)
    args = ap.parse_args()

    if args.target not in ALLOWED_HOSTS and os.environ.get("FORCE") != "1":
        print(f"REFUSED: target {args.target} is outside lab scope", file=sys.stderr)
        return 2

    base_url = f"http://{args.target}:{args.port}"
    stats = {
        "target": base_url,
        "duration_target_s": args.duration,
        "concurrency": args.concurrency,
        "timeout_s": args.timeout,
        "start_utc": utc_ms(),
        "requests_sent": 0,
        "ok": 0,
        "http_4xx": 0,
        "http_5xx": 0,
        "timeouts": 0,
        "errors": 0,
    }
    lock = threading.Lock()
    t0 = time.monotonic()
    deadline = t0 + args.duration

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futs = [
            pool.submit(worker, base_url, deadline, args.timeout, stats, lock)
            for _ in range(args.concurrency)
        ]
        for f in futs:
            f.result()

    stats["end_utc"] = utc_ms()
    stats["elapsed_s"] = round(time.monotonic() - t0, 3)

    out_text = json.dumps(stats, indent=2)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(out_text + "\n")
    print(out_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
