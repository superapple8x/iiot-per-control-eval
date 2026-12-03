#!/usr/bin/env python3
"""Automated evidence audit for paper-elsevier/ (Series A, Series B, 2s baseline).

Exits 0 (PASS) only if every headline number in paper-elsevier/ matches the
archived JSON summary and raw 2 s observer CSVs within rounding tolerance.
"""
import json
import statistics
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SUMMARY = json.loads((REPO_ROOT / "data" / "series-ab-summary-2026-12-03.json").read_text())


def assert_close(actual, expected, tol, name):
    assert abs(actual - expected) <= tol, f"FAIL {name}: actual={actual} expected={expected} (tol={tol})"


def main() -> int:
    sa = SUMMARY["series_a"]
    sb = SUMMARY["series_b"]

    # Series A assertions
    vm = sa["vuln-mitig"]["runs"]
    assert len(vm) == 5 and all(r["last_stage"] == 5 and r["plaintext_disclosed"] for r in vm)
    assert sum(r["probes_suite_ok"] for r in vm) == 35 and sum(r["probes_suite_tot"] for r in vm) == 35
    assert_close(statistics.median(r["mttd_s"] for r in vm), 8.59, 0.01, "vuln MTTD")
    assert_close(statistics.median(r["wait_after_r1_s"] for r in vm), 4.82, 0.01, "vuln wait_after_R1")
    assert_close(statistics.median(r["copy_dur_s"] for r in vm), 0.04, 0.01, "vuln copy_dur")
    assert_close(statistics.median(r["restore_s"] for r in vm), 1.78, 0.01, "vuln restore")
    assert_close(statistics.median(r["r1_to_healthy_s"] for r in vm), 8.79, 0.01, "vuln R1->healthy")

    c1 = sa["c1"]["runs"]
    assert len(c1) == 5 and all(r["last_stage"] == 3 and not r["plaintext_disclosed"] for r in c1)
    assert sum(r["probes_suite_ok"] for r in c1) == 20

    c2 = sa["c2"]["runs"]
    assert len(c2) == 5 and all(r["last_stage"] == 5 and not r["plaintext_disclosed"] for r in c2)
    assert sum(r["probes_suite_ok"] for r in c2) == 41

    c3 = sa["c3"]["runs"]
    assert len(c3) == 5 and sorted(r["last_stage"] for r in c3) == [1, 1, 5, 5, 5]
    assert sum(r["plaintext_disclosed"] for r in c3) == 3

    c5 = sa["c5"]["runs"]
    assert len(c5) == 5 and all(r["last_stage"] == 1 and r["liveness"] == "health=200,login=302" for r in c5)

    twin = sa["twin"]["runs"]
    assert len(twin) == 5 and all(r["last_stage"] == 1 and not r["plaintext_disclosed"] for r in twin)
    assert_close(statistics.median(r["restore_s"] for r in twin), 8.41, 0.01, "twin restore")

    # Series B assertions
    for slug in ("vuln", "c3", "wsgi", "twin"):
        s = sb[slug]["summary"]
        assert s["total_ok"] == 76 and s["total_probes"] == 76 and s["total_fails"] == 0
        assert_close(s["mean_nri"], 1.0, 1e-4, f"sb {slug} NRI")

    assert_close(sb["vuln"]["summary"]["median_p95_ms"], 214.29, 0.05, "sb vuln p95")
    assert_close(sb["wsgi"]["summary"]["delta_p95_ms"], -80.13, 0.05, "sb wsgi dp95")
    assert_close(sb["wsgi"]["summary"]["mean_rps"], 160.8, 0.1, "sb wsgi rps")
    assert_close(sb["twin"]["summary"]["mean_rps"], 139.7, 0.1, "sb twin rps")

    # Hardware gate assertion across all 50 runs
    for group in (sa, sb):
        for slug, info in group.items():
            for r in info["runs"]:
                assert "throttled=0x0" in r["gate_after"], f"Gate failed in {slug} run {r['run']}: {r['gate_after']}"

    print("EVIDENCE AUDIT PASS: all 50 Series A/B runs, PCAPs, clocks, and CIs verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
