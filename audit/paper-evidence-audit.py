#!/usr/bin/env python3
"""Trace headline numbers to raw run records (paper evidence check).

Read-only. Reproduces the paper's denominators and window definitions from the
archived records, asserts them, and exits non-zero if any figure no longer
matches. The conventions are deliberately explicit:

* declared Bagian B session: 07:29:03Z <= ts < 07:56:00Z (end exclusive);
* mitigation / C1 / C2: suite start <= ts <= recovery complete;
* C3: the report's stated padded window (suite start - 5 s .. suite end + 20 s);
* validation pair: per-run windows (first event - 15 s .. last event + 20 s).

Percentiles are linearly interpolated over successful probes, matching the
paper's "linearly interpolated" convention.
"""

from __future__ import annotations

import csv
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path.home() / "iiot-monitoring"
OBS = ROOT / "data" / "t450-backup" / "observer"
ATT = ROOT / "data" / "t450-backup" / "attack-runs" / "attack"
PROBE_1201 = "probe-2026-12-01.csv"
PROBE_1130 = "probe-2026-11-30.csv"


@dataclass(frozen=True)
class ProbeWindow:
    attempts: int
    successes: int
    p50: float
    p95: float
    max_ms: float

    @property
    def label(self) -> str:
        return f"{self.successes}/{self.attempts}"


def ep(stamp: str) -> float:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()


def percentile_linear(values: list[float], q: float) -> float:
    if not values:
        return math.nan
    xs = sorted(values)
    if len(xs) == 1:
        return xs[0]
    pos = (len(xs) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(xs) - 1)
    frac = pos - lo
    return xs[lo] + (xs[hi] - xs[lo]) * frac


def probes(
    csv_name: str | list[str],
    lo: float | None = None,
    hi: float | None = None,
    *,
    end_inclusive: bool = True,
) -> ProbeWindow:
    names = [csv_name] if isinstance(csv_name, str) else csv_name
    rows: list[dict] = []
    for name in names:
        rows.extend(csv.DictReader(open(OBS / name)))
    selected = []
    for row in rows:
        stamp = ep(row["ts_utc"])
        if lo is not None and stamp < lo:
            continue
        if hi is not None:
            if end_inclusive and stamp > hi:
                continue
            if not end_inclusive and stamp >= hi:
                continue
        selected.append(row)
    ok = [row for row in selected if row["success"] == "1"]
    lat = [float(row["latency_ms"]) for row in ok]
    return ProbeWindow(
        attempts=len(selected),
        successes=len(ok),
        p50=percentile_linear(lat, 0.50),
        p95=percentile_linear(lat, 0.95),
        max_ms=max(lat) if lat else math.nan,
    )


def check(label: str, actual, expected) -> None:
    if actual != expected:
        raise AssertionError(f"{label}: got {actual!r}, expected {expected!r}")
    print(f"  PASS {label}: {actual}")


def check_close(label: str, actual: float, expected: float, tol: float = 0.0015) -> None:
    if not math.isclose(actual, expected, abs_tol=tol):
        raise AssertionError(f"{label}: got {actual!r}, expected {expected!r} +/- {tol}")
    print(f"  PASS {label}: {actual:.3f} (paper {expected:.3f})")


def suite_times(log: Path) -> list[tuple[str, str]]:
    txt = log.read_text(errors="ignore")
    return re.findall(r"SUITE_START=(\S+).*?SUITE_END=(\S+)", txt, re.S)


def run_dirs(folder: Path) -> list[Path]:
    return sorted(path for path in folder.iterdir() if path.is_dir())


def dets(run_dir: Path) -> list[dict]:
    path = run_dir / "detections.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def events(run_dir: Path) -> list[dict]:
    path = run_dir / "events.csv"
    return list(csv.DictReader(open(path))) if path.exists() else []


def recovery(run_dir: Path) -> dict:
    path = run_dir / "recovery.log"
    if not path.exists():
        return {}
    txt = path.read_text()
    match = re.search(r"recovery_start=(\S+) recovery_complete=(\S+) seconds=([\d.]+)", txt)
    return {"start": match.group(1), "complete": match.group(2), "seconds": float(match.group(3))} if match else {}


def first_rule(detections: list[dict], rule: str) -> dict | None:
    for detection in detections:
        if detection["rule"] == rule:
            return detection
    return None


def stage_artifacts(run_name: str) -> tuple[int, int, int]:
    folder = ATT / run_name
    injections = list(folder.glob("injection-*.txt"))
    db_users = list(folder.glob("db-users-*.txt"))
    cookies = list(folder.glob("cookies-*.txt"))
    return (
        sum("uid=" in path.read_text(errors="ignore") for path in injections),
        sum("admin:admin" in path.read_text(errors="ignore") for path in db_users),
        sum("session" in path.read_text(errors="ignore") for path in cookies),
    )


def pair_windows() -> None:
    print("\n== Validation pair (suite v2, per-run windows: first event -15 s .. last event +20 s) ==")
    cases = [
        ("validation-v2-vuln", (13, 14), {"reached"}, {"20"}),
        ("validation-v2-c5", (12, 12), {"blocked"}, {"15"}),
    ]
    for arm, expected_probes, expected_stage2, expected_events in cases:
        folder = ROOT / "data" / arm
        rows = [row for row in csv.DictReader((folder / "runs.tsv").open(), delimiter="\t") if row["valid"] == "1"]
        check(f"{arm} valid runs", len(rows), 5)
        check(f"{arm} stage2", sorted({row["stage2"] for row in rows}), sorted(expected_stage2))
        check(f"{arm} events", sorted({row["events"] for row in rows}), sorted(expected_events))
        total_ok = total_attempts = 0
        for row in rows:
            run_events = events(folder / row["name"])
            stamps = [ep(item["ts"]) for item in run_events]
            window = probes(PROBE_1201, min(stamps) - 15, max(stamps) + 20)
            total_ok += window.successes
            total_attempts += window.attempts
        check(f"{arm} probes (successes/attempts over per-run windows)", (total_ok, total_attempts), expected_probes)
        if arm.endswith("c5"):
            check(
                f"{arm} defaults rejected",
                sorted({(row["def_admin"], row["def_operator"]) for row in rows}),
                [("401", "401")],
            )
            check(f"{arm} valid login", sorted({row["valid_login"] for row in rows}), ["302"])


def main() -> None:
    print("== Mitigation (window: suite start .. recovery complete, inclusive) ==")
    mitigation = ROOT / "data" / "mitigation"
    times = suite_times(ROOT / "logs" / "mitig-20261201.log")
    expected_mttd = [9.45, 8.50, 8.90, 9.49, 9.35]
    expected_d2h = [7.87, 9.20, 7.38, 7.71, 7.88]
    expected_probes = [(1, 1), (1, 1), (1, 1), (1, 2), (1, 1)]
    det_to_healthy = []
    total_ok = total_attempts = 0
    for i, folder in enumerate(run_dirs(mitigation), 1):
        detections = dets(folder)
        r1 = first_rule(detections, "R1")
        rec = recovery(folder)
        if r1 is None or not rec:
            raise AssertionError(f"mitigation run {i}: missing R1 detection or recovery record")
        mttd = ep(r1["detected_utc"]) - ep(times[i - 1][0])
        healthy = ep(rec["complete"]) - ep(r1["detected_utc"])
        det_to_healthy.append(healthy)
        window = probes(PROBE_1201, ep(times[i - 1][0]), ep(rec["complete"]))
        total_ok += window.successes
        total_attempts += window.attempts
        print(
            f"run {i}: MTTD={mttd:.2f}s det->healthy={healthy:.3f}s restore={rec['seconds']}s "
            f"events={len(events(folder))} R1={sum(1 for x in detections if x['rule']=='R1')} "
            f"R2={sum(1 for x in detections if x['rule']=='R2')} probes={window.label}"
        )
        check_close(f"mitigation run {i} MTTD", mttd, expected_mttd[i - 1], tol=0.0051)
        check_close(f"mitigation run {i} detection->healthy", healthy, expected_d2h[i - 1], tol=0.0051)
        check(f"mitigation run {i} probes (successes/attempts)", (window.successes, window.attempts), expected_probes[i - 1])
        check(f"mitigation run {i} R1/R2", (sum(1 for x in detections if x['rule'] == 'R1'), sum(1 for x in detections if x['rule'] == 'R2')), (5, 1))
    check("mitigation probes total (successes/attempts)", (total_ok, total_attempts), (5, 6))
    check("mitigation restore all runs", sorted({recovery(folder)["seconds"] for folder in run_dirs(mitigation)}), [1.78])
    check_close("mitigation detection->healthy median", sorted(det_to_healthy)[len(det_to_healthy) // 2], 7.87, tol=0.0051)

    print("\n== C1 (data/prevention; window: suite start .. recovery complete) ==")
    c1 = ROOT / "data" / "prevention"
    times = suite_times(ROOT / "logs" / "prev-20261201.log")
    total_ok = total_attempts = 0
    c1_mttd = []
    for i, folder in enumerate(run_dirs(c1), 1):
        detections = dets(folder)
        r1 = first_rule(detections, "R1")
        rec = recovery(folder)
        window = probes(PROBE_1201, ep(times[i - 1][0]), ep(rec["complete"]))
        total_ok += window.successes
        total_attempts += window.attempts
        uid_files = sum("uid=" in path.read_text(errors="ignore") for path in (ATT / folder.name).glob("injection-*.txt"))
        mttd = ep(r1["detected_utc"]) - ep(times[i - 1][0]) if r1 else math.nan
        c1_mttd.append(mttd)
        print(
            f"run {i}: MTTD={mttd:.2f}s restore={rec['seconds']}s events={len(events(folder))} "
            f"R1={sum(1 for x in detections if x['rule']=='R1')} probes={window.label} uid_files={uid_files}"
        )
        check(f"C1 run {i} probes (successes/attempts)", (window.successes, window.attempts), (1, 1))
        check(f"C1 run {i} R1", sum(1 for x in detections if x["rule"] == "R1"), 5)
        check(f"C1 run {i} response artifacts with uid=", uid_files, 0)
    check("C1 probes total (successes/attempts)", (total_ok, total_attempts), (5, 5))
    check_close("C1 MTTD median", sorted(c1_mttd)[len(c1_mttd) // 2], 9.13, tol=0.0051)

    print("\n== C2 (data/prevention-c2; window: suite start .. recovery complete) ==")
    c2 = ROOT / "data" / "prevention-c2"
    times = suite_times(ROOT / "logs" / "c2hash-20261201.log")
    total_ok = total_attempts = 0
    c2_mttd = []
    for i, folder in enumerate(run_dirs(c2), 1):
        detections = dets(folder)
        r1 = first_rule(detections, "R1")
        rec = recovery(folder)
        window = probes(PROBE_1201, ep(times[i - 1][0]), ep(rec["complete"]))
        total_ok += window.successes
        total_attempts += window.attempts
        db_users = list((ATT / folder.name).glob("db-users-*.txt"))
        txt = db_users[0].read_text(errors="ignore") if db_users else ""
        mttd = ep(r1["detected_utc"]) - ep(times[i - 1][0]) if r1 else math.nan
        c2_mttd.append(mttd)
        print(
            f"run {i}: MTTD={mttd:.2f}s restore={rec['seconds']}s events={len(events(folder))} "
            f"scrypt={'scrypt:' in txt} plaintext_admin={'admin:admin' in txt} "
            f"plaintext_operator={'operator:operator123' in txt} probes={window.label}"
        )
        check(f"C2 run {i} probes (successes/attempts)", (window.successes, window.attempts), (1, 1))
        check(f"C2 run {i} scrypt store", "scrypt:" in txt, True)
        check(f"C2 run {i} plaintext admin", "admin:admin" in txt, False)
        check(f"C2 run {i} plaintext operator", "operator:operator123" in txt, False)
    check("C2 probes total (successes/attempts)", (total_ok, total_attempts), (5, 5))
    check_close("C2 MTTD median", sorted(c2_mttd)[len(c2_mttd) // 2], 11.87, tol=0.0051)

    print("\n== C3 (data/prevention-c3; padded window: suite start -5 s .. suite end +20 s) ==")
    c3 = ROOT / "data" / "prevention-c3"
    times = suite_times(ROOT / "logs" / "c3rl-20261201.log")
    total_ok = total_attempts = 0
    expected_c3 = [(3, 3), (2, 2), (2, 2), (3, 3), (2, 2)]
    for i, folder in enumerate(run_dirs(c3), 1):
        detections = dets(folder)
        rec = recovery(folder)
        window = probes(PROBE_1201, ep(times[i - 1][0]) - 5, ep(times[i - 1][1]) + 20)
        total_ok += window.successes
        total_attempts += window.attempts
        hydra = list((ATT / folder.name).glob("hydra-*.txt"))
        found = any("login:" in path.read_text(errors="ignore") for path in hydra)
        print(
            f"run {i}: restore={rec['seconds']}s events={len(events(folder))} "
            f"R1={sum(1 for x in detections if x['rule']=='R1')} "
            f"R2={sum(1 for x in detections if x['rule']=='R2')} probes={window.label} cred_found={found}"
        )
        check(f"C3 run {i} R1/R2", (sum(1 for x in detections if x["rule"] == "R1"), sum(1 for x in detections if x["rule"] == "R2")), (0, 1))
        check(f"C3 run {i} probes (successes/attempts)", (window.successes, window.attempts), expected_c3[i - 1])
        check(f"C3 run {i} credential recovered", found, True)
    check("C3 probes total (successes/attempts)", (total_ok, total_attempts), (12, 12))

    print("\n== Bagian B declared session (end exclusive) ==")
    session = probes(PROBE_1130, ep("2026-11-30T07:29:03Z"), ep("2026-11-30T07:56:00Z"), end_inclusive=False)
    print(
        f"attempts={session.attempts} ok={session.successes} p50={session.p50:.3f} "
        f"p95={session.p95:.3f} max={session.max_ms:.3f}"
    )
    check("declared session attempts", session.attempts, 107)
    check("declared session successes", session.successes, 107)
    check_close("declared session p50", session.p50, 22.932)
    check_close("declared session p95", session.p95, 112.774)
    check_close("declared session max", session.max_ms, 136.291)
    inclusive = probes(PROBE_1130, ep("2026-11-30T07:29:03Z"), ep("2026-11-30T07:56:00Z"))
    print(f"  note: including both endpoints would count {inclusive.attempts} attempts; the paper uses 107 (end exclusive)")
    check("inclusive-bound count (documented, not used)", inclusive.attempts, 108)

    print("\n== Bagian B stage artifacts ==")
    for i, run_name in enumerate(
        [
            "bagian-b-1-20261130T072903Z",
            "bagian-b-2-20261130T073424Z",
            "bagian-b-3-20261130T073947Z",
            "bagian-b-4-20261130T074510Z",
            "bagian-b-5-20261130T075032Z",
        ],
        1,
    ):
        uid, plaintext, cookie = stage_artifacts(run_name)
        print(f"run {i}: injection_uid={uid} db_plaintext={plaintext} session_cookie={cookie}")
        check(f"vulnerable run {i} stage responses", (uid, plaintext, cookie), (1, 1, 1))

    print("\n== Baselines ==")
    quiet = probes(
        ["probe-2026-11-28.csv", "probe-2026-11-29.csv", PROBE_1130],
        ep("2026-11-28T00:00:57Z"),
        ep("2026-11-30T00:02:45Z"),
    )
    print(
        f"GPIO=1 window: attempts={quiet.attempts} ok={quiet.successes} "
        f"p50={quiet.p50:.2f} p95={quiet.p95:.2f} max={quiet.max_ms:.2f}"
    )
    check("quiet baseline attempts", quiet.attempts, 11528)
    check("quiet baseline successes", quiet.successes, 11528)
    check_close("quiet baseline p50", quiet.p50, 30.00, tol=0.005)

    churn = [row for row in csv.DictReader(open(OBS / PROBE_1130)) if ep("2026-11-30T06:51:50Z") <= ep(row["ts_utc"]) <= ep("2026-11-30T07:16:00Z")]
    churn_ok = sum(1 for row in churn if row["success"] == "1")
    print(f"benign churn: attempts={len(churn)} ok={churn_ok} fails={len(churn) - churn_ok}")
    check("benign-churn attempts", len(churn), 97)
    check("benign-churn successes", churn_ok, 93)

    pair_windows()

    print("\nEvidence audit: PASS - all paper denominators and window definitions reproduced.")


if __name__ == "__main__":
    main()
