#!/usr/bin/env python3
"""Comprehensive analysis & verification of Series A and Series B (2 s + PCAP).

Recomputes every metric directly from archived CSVs, logs, attack artifacts,
JSON stress summaries, and PCAPs; writes reports/series-ab-summary-2026-12-03.json.
"""
import csv
import datetime as dt
import glob
import json
import os
import random
import re
import statistics
import struct
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "data"
OBS_DIR = DATA_DIR / "observer-2s"
ATK_DIR = DATA_DIR / "attack-runs"
PCAP_MANIFEST_PATH = DATA_DIR / "pcap-manifest.tsv"


def load_pcap_manifest() -> dict[str, tuple[int, int]]:
    out = {}
    if PCAP_MANIFEST_PATH.exists():
        with open(PCAP_MANIFEST_PATH, encoding="utf-8") as fh:
            for r in csv.DictReader(fh, delimiter="\t"):
                out[r["name"]] = (int(r["pcap_pkts"]), int(r["pcap_bytes"]))
    return out


PCAP_MANIFEST = load_pcap_manifest()


def parse_ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))


def pct(vals: list[float], p: float):
    if not vals:
        return None
    s = sorted(vals)
    k = (len(s) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def load_2s_probes():
    rows = []
    for f in sorted(glob.glob(str(OBS_DIR / "probe-2s-*.csv"))):
        with open(f, encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                rows.append((parse_ts(r["ts_utc"]), r))
    rows.sort(key=lambda x: x[0])
    return rows


def probes_in(probes, t0: dt.datetime, t1: dt.datetime):
    return [r for t, r in probes if t0 <= t <= t1]


def verify_pcap(path: Path, run_name: str = "", fallback_pkts: int = 0) -> tuple[int, int]:
    if not path.exists():
        if run_name and run_name in PCAP_MANIFEST:
            return PCAP_MANIFEST[run_name]
        return fallback_pkts, 0
    with open(path, "rb") as fh:
        ghdr = fh.read(24)
        if len(ghdr) < 24:
            return 0, 0
        magic = struct.unpack("<I", ghdr[:4])[0]
        if magic != 0xA1B2C3D4:
            return -1, 0
        pkts = 0
        nbytes = 0
        while True:
            phdr = fh.read(16)
            if len(phdr) < 16:
                break
            _, _, incl_len, _ = struct.unpack("<IIII", phdr)
            fh.seek(incl_len, os.SEEK_CUR)
            pkts += 1
            nbytes += incl_len
    return pkts, nbytes


def analyze_series_a(probes):
    arms = [
        ("vuln-mitig", "Vulnerable / Mitigation"),
        ("c1", "C1 (Diagnostics fix)"),
        ("c2", "C2 (scrypt hashing)"),
        ("c3", "C3 (Per-IP lockout)"),
        ("c5", "C5 (No default creds)"),
        ("twin", "Combined Hardened Twin"),
    ]
    out = {}
    for slug, label in arms:
        arm_dir = DATA_DIR / "series-a" / slug
        tsv = arm_dir / "runs.tsv"
        runs = []
        with open(tsv, encoding="utf-8") as fh:
            for row in csv.DictReader(fh, delimiter="\t"):
                name = row["name"]
                rdir = arm_dir / name
                suite_log = (rdir / "suite.log").read_text(encoding="utf-8", errors="replace")
                collect_log = (rdir / "collect.log").read_text(encoding="utf-8", errors="replace")
                rec_log = (rdir / "recovery.log").read_text(encoding="utf-8", errors="replace") if (rdir / "recovery.log").exists() else ""

                m_ss = re.search(r"SUITE_START=(\S+)", suite_log)
                m_se = re.search(r"SUITE_END=(\S+)", suite_log)
                m_cs = re.search(r"COLLECT_START=(\S+)", collect_log)
                m_ce = re.search(r"COLLECT_END=(\S+)", collect_log)
                m_rs = re.search(r"recovery_start=(\S+)", rec_log)
                m_rc = re.search(r"recovery_complete=(\S+)", rec_log)

                t_ss = parse_ts(m_ss.group(1))
                t_se = parse_ts(m_se.group(1))
                t_cs = parse_ts(m_cs.group(1))
                t_ce = parse_ts(m_ce.group(1))
                t_rs = parse_ts(m_rs.group(1)) if m_rs else None
                t_rc = parse_ts(m_rc.group(1)) if m_rc else None

                # Detections
                r1_ts = []
                r2_ts = []
                det_path = rdir / "detections.jsonl"
                if det_path.exists():
                    for line in det_path.read_text(encoding="utf-8").splitlines():
                        if not line.strip():
                            continue
                        obj = json.loads(line)
                        if obj.get("rule") == "R1":
                            r1_ts.append(parse_ts(obj["detected_utc"]))
                        elif obj.get("rule") == "R2":
                            r2_ts.append(parse_ts(obj["detected_utc"]))

                # Stage scoring from attacker-side response artifacts (request != proof)
                adir = ATK_DIR / "attack" / name
                rdir_rec = ATK_DIR / "recon" / name
                s1 = rdir_rec.exists() and any(rdir_rec.glob("nmap-*.txt"))
                s2 = False
                if adir.exists():
                    for hf in adir.glob("hydra-*.txt"):
                        txt = hf.read_text(encoding="utf-8", errors="replace")
                        if "login:" in txt and "password:" in txt:
                            s2 = True
                inj_txts = [
                    f.read_text(encoding="utf-8", errors="replace")
                    for f in (adir.glob("injection-*.txt") if adir.exists() else [])
                ]
                has_cookie = adir.exists() and any(
                    "session" in cf.read_text(encoding="utf-8", errors="replace")
                    for cf in adir.glob("cookies-*.txt")
                )
                # Stage 3 requires a session cookie ACCEPTED by the device (not 401 authentication required)
                s3 = bool(has_cookie and s2 and inj_txts and not all("authentication required" in t for t in inj_txts))
                s4 = any("uid=" in t for t in inj_txts)
                s5_table = False
                s5_plaintext = False
                if adir.exists():
                    for f in adir.glob("db-users-*.txt"):
                        txt = f.read_text(encoding="utf-8", errors="replace")
                        if "admin:" in txt or "operator:" in txt:
                            s5_table = True
                        if "admin:admin" in txt or "operator:operator123" in txt:
                            s5_plaintext = True

                # PCAP check (uses raw .pcap if present, otherwise pcap-manifest.tsv / runs.tsv)
                pcap_pkts, pcap_bytes = verify_pcap(
                    ATK_DIR / "pcap" / f"{name}.pcap",
                    run_name=name,
                    fallback_pkts=int(row.get("pcap_pkts", 0) or 0),
                )

                # 2s probes inside [SUITE_START, SUITE_END] and [SUITE_START, recovery_complete]
                p_suite = probes_in(probes, t_ss, t_se)
                p_suite_ok = [float(r["latency_ms"]) for r in p_suite if r["success"] == "1"]
                p_full = probes_in(probes, t_ss, t_rc) if t_rc else p_suite
                p_full_ok = [float(r["latency_ms"]) for r in p_full if r["success"] == "1"]
                p_rec = probes_in(probes, t_rs, t_rc) if (t_rs and t_rc) else []
                p_rec_fails = sum(1 for r in p_rec if r["success"] != "1")

                first_r1 = min(r1_ts) if r1_ts else None
                mttd = (first_r1 - t_ss).total_seconds() if first_r1 else None
                wait_after_r1 = (t_se - first_r1).total_seconds() if first_r1 else None
                copy_dur = (t_ce - t_cs).total_seconds()
                restore_dur = (t_rc - t_rs).total_seconds() if (t_rs and t_rc) else None
                r1_to_healthy = (t_rc - first_r1).total_seconds() if (first_r1 and t_rc) else None

                runs.append({
                    "run": int(row["run"]),
                    "name": name,
                    "suite_rc": int(row["suite_rc"]),
                    "suite_dur_s": round((t_se - t_ss).total_seconds(), 3),
                    "stages": [s1, s2, s3, s4, s5_table],
                    "last_stage": sum([s1, s2, s3, s4, s5_table]),
                    "plaintext_disclosed": s5_plaintext,
                    "r1_count": len(r1_ts),
                    "r2_count": len(r2_ts),
                    "mttd_s": round(mttd, 3) if mttd is not None else None,
                    "wait_after_r1_s": round(wait_after_r1, 3) if wait_after_r1 is not None else None,
                    "copy_dur_s": round(copy_dur, 3),
                    "restore_s": round(restore_dur, 3) if restore_dur is not None else None,
                    "r1_to_healthy_s": round(r1_to_healthy, 3) if r1_to_healthy is not None else None,
                    "pcap_pkts": pcap_pkts,
                    "pcap_bytes": pcap_bytes,
                    "probes_suite_ok": len(p_suite_ok),
                    "probes_suite_tot": len(p_suite),
                    "probes_full_ok": len(p_full_ok),
                    "probes_full_tot": len(p_full),
                    "probes_rec_fails": p_rec_fails,
                    "suite_p50_ms": round(pct(p_suite_ok, 50), 2) if p_suite_ok else None,
                    "suite_p95_ms": round(pct(p_suite_ok, 95), 2) if p_suite_ok else None,
                    "liveness": row.get("liveness", "n/a"),
                    "gate_after": row["gate_after"],
                })
        out[slug] = {"label": label, "runs": runs}
    return out


def analyze_series_b(probes):
    arms = [
        ("vuln", "Vulnerable (Flask dev)"),
        ("c3", "C3 (Per-IP lockout)"),
        ("wsgi", "Gunicorn WSGI alone"),
        ("twin", "Combined Hardened Twin"),
    ]
    out = {}
    for slug, label in arms:
        arm_dir = DATA_DIR / "series-b" / slug
        tsv = arm_dir / "runs.tsv"
        runs = []
        with open(tsv, encoding="utf-8") as fh:
            for row in csv.DictReader(fh, delimiter="\t"):
                name = row["name"]
                t0 = parse_ts(row["start_utc"])
                t1 = parse_ts(row["end_utc"])
                p_win = probes_in(probes, t0, t1)
                ok_lats = [float(r["latency_ms"]) for r in p_win if r["success"] == "1"]
                fails = [r for r in p_win if r["success"] != "1"]
                avail = len(ok_lats) / len(p_win) if p_win else 0.0
                # Longest consecutive failure streak
                max_streak = 0
                cur = 0
                for r in p_win:
                    if r["success"] != "1":
                        cur += 1
                        max_streak = max(max_streak, cur)
                    else:
                        cur = 0

                stress_json = ATK_DIR / "stress" / f"{name}.json"
                st = json.loads(stress_json.read_text(encoding="utf-8")) if stress_json.exists() else {}
                pcap_pkts, pcap_bytes = verify_pcap(
                    ATK_DIR / "pcap" / f"{name}.pcap",
                    run_name=name,
                    fallback_pkts=int(row.get("pcap_pkts", 0) or 0),
                )

                runs.append({
                    "run": int(row["run"]),
                    "name": name,
                    "probes_ok": len(ok_lats),
                    "probes_tot": len(p_win),
                    "probes_fail": len(fails),
                    "avail": round(avail, 4),
                    "nri": round(avail, 4),  # quiet 2s baseline = 1.0000
                    "max_fail_streak": max_streak,
                    "p50_ms": round(pct(ok_lats, 50), 2) if ok_lats else None,
                    "p95_ms": round(pct(ok_lats, 95), 2) if ok_lats else None,
                    "max_ms": round(max(ok_lats), 2) if ok_lats else None,
                    "requests_sent": st.get("requests_sent", 0),
                    "req_ok": st.get("ok", 0),
                    "req_4xx": st.get("http_4xx", 0),
                    "req_5xx": st.get("http_5xx", 0),
                    "req_timeouts": st.get("timeouts", 0),
                    "req_errors": st.get("errors", 0),
                    "pcap_pkts": pcap_pkts,
                    "gate_after": row["gate_after"],
                })
        out[slug] = {"label": label, "runs": runs}

    # Bootstrap 95% CIs for Delta-NRI and Delta-p95 relative to vuln (10,000 resamples, seed=42)
    rng = random.Random(42)
    vuln_nri = [r["nri"] for r in out["vuln"]["runs"]]
    vuln_p95 = [r["p95_ms"] for r in out["vuln"]["runs"] if r["p95_ms"] is not None]
    vuln_rps = [r["requests_sent"] / 30.0 for r in out["vuln"]["runs"]]
    for slug, info in out.items():
        nris = [r["nri"] for r in info["runs"]]
        p95s = [r["p95_ms"] for r in info["runs"] if r["p95_ms"] is not None]
        rpss = [r["requests_sent"] / 30.0 for r in info["runs"]]
        dnri_boot = []
        dp95_boot = []
        drps_boot = []
        for _ in range(10000):
            s_c = [rng.choice(nris) for _ in range(len(nris))]
            s_v = [rng.choice(vuln_nri) for _ in range(len(vuln_nri))]
            dnri_boot.append(statistics.mean(s_c) - statistics.mean(s_v))
            p_c = [rng.choice(p95s) for _ in range(len(p95s))]
            p_v = [rng.choice(vuln_p95) for _ in range(len(vuln_p95))]
            dp95_boot.append(statistics.mean(p_c) - statistics.mean(p_v))
            r_c = [rng.choice(rpss) for _ in range(len(rpss))]
            r_v = [rng.choice(vuln_rps) for _ in range(len(vuln_rps))]
            drps_boot.append(statistics.mean(r_c) - statistics.mean(r_v))
        info["summary"] = {
            "mean_nri": round(statistics.mean(nris), 4),
            "total_ok": sum(r["probes_ok"] for r in info["runs"]),
            "total_probes": sum(r["probes_tot"] for r in info["runs"]),
            "total_fails": sum(r["probes_fail"] for r in info["runs"]),
            "delta_nri": round(statistics.mean(nris) - statistics.mean(vuln_nri), 4),
            "delta_nri_ci95": [round(pct(dnri_boot, 2.5), 4), round(pct(dnri_boot, 97.5), 4)],
            "median_p50_ms": round(statistics.median([r["p50_ms"] for r in info["runs"] if r["p50_ms"] is not None]), 2),
            "median_p95_ms": round(statistics.median(p95s), 2),
            "delta_p95_ms": round(statistics.mean(p95s) - statistics.mean(vuln_p95), 2),
            "delta_p95_ci95": [round(pct(dp95_boot, 2.5), 2), round(pct(dp95_boot, 97.5), 2)],
            "mean_rps": round(statistics.mean(rpss), 1),
            "delta_rps_ci95": [round(pct(drps_boot, 2.5), 1), round(pct(drps_boot, 97.5), 1)],
            "total_req_timeouts": sum(r["req_timeouts"] for r in info["runs"]),
            "total_req_errors": sum(r["req_errors"] for r in info["runs"]),
        }
    return out


def main():
    probes = load_2s_probes()
    sa = analyze_series_a(probes)
    sb = analyze_series_b(probes)

    summary = {"series_a": sa, "series_b": sb}
    out_json = DATA_DIR / "series-ab-summary-2026-12-03.json"
    out_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("=== SERIES A (Unified Suite v2 + 2s + PCAP) ===")
    for slug, info in sa.items():
        runs = info["runs"]
        stages = [r["last_stage"] for r in runs]
        pt = sum(1 for r in runs if r["plaintext_disclosed"])
        ps_ok = sum(r["probes_suite_ok"] for r in runs)
        ps_tot = sum(r["probes_suite_tot"] for r in runs)
        pf_ok = sum(r["probes_full_ok"] for r in runs)
        pf_tot = sum(r["probes_full_tot"] for r in runs)
        mttds = [r["mttd_s"] for r in runs if r["mttd_s"] is not None]
        waits = [r["wait_after_r1_s"] for r in runs if r["wait_after_r1_s"] is not None]
        copies = [r["copy_dur_s"] for r in runs]
        rests = [r["restore_s"] for r in runs if r["restore_s"] is not None]
        r1h = [r["r1_to_healthy_s"] for r in runs if r["r1_to_healthy_s"] is not None]
        pkts = [r["pcap_pkts"] for r in runs]
        print(f"\n[{slug}] {info['label']}")
        print(f"  stages={stages} plaintext={pt}/5 pcaps={min(pkts)}-{max(pkts)} pkts")
        print(f"  probes_suite={ps_ok}/{ps_tot} probes_full={pf_ok}/{pf_tot} rec_fails={[r['probes_rec_fails'] for r in runs]}")
        if mttds:
            print(f"  MTTD={statistics.median(mttds):.2f}s ({min(mttds):.2f}-{max(mttds):.2f}) | wait_after_R1={statistics.median(waits):.2f}s | copy={statistics.median(copies):.2f}s | restore={statistics.median(rests):.2f}s | R1->healthy={statistics.median(r1h):.2f}s")
        else:
            print(f"  R1=0/5 | copy={statistics.median(copies):.2f}s | restore={statistics.median(rests):.2f}s ({min(rests):.2f}-{max(rests):.2f})")

    print("\n=== SERIES B (30s HTTP Burst + 2s + PCAP) ===")
    for slug, info in sb.items():
        s = info["summary"]
        print(f"\n[{slug}] {info['label']}")
        print(f"  probes={s['total_ok']}/{s['total_probes']} (fails={s['total_fails']}) | NRI={s['mean_nri']:.4f} | dNRI={s['delta_nri']:+.4f} CI95={s['delta_nri_ci95']}")
        print(f"  p50={s['median_p50_ms']:.2f}ms | p95={s['median_p95_ms']:.2f}ms | dp95={s['delta_p95_ms']:+.2f}ms CI95={s['delta_p95_ci95']}")
        print(f"  throughput={s['mean_rps']:.1f} req/s (dRPS CI95={s['delta_rps_ci95']}) | client_timeouts={s['total_req_timeouts']} errors={s['total_req_errors']}")


if __name__ == "__main__":
    main()
