# Reproducible Artifact — Physical IIoT Per-Control Security Evaluation (K3)

This repository accompanies the manuscript **"Measuring What Each Control Buys: Per-Control Empirical Evaluation and Measurement Validity on a Physical IIoT Device"** (*Derry Arya Saputra, M Rafif Farihan, Muhammad Ikhsan Revaldi — Universitas Sriwijaya*).

## Repository Layout

- `cwe-manifest.json` — Machine-readable mapping of weaknesses V1–V7 (`CWE-78`, `CWE-256`, `CWE-307`, `CWE-798`, `CWE-352`, `CWE-614`/`CWE-1004`, `CWE-400`/`CWE-250`) between the vulnerable reference and combined hardened twin.
- `vulnerable-reference/` — Canonical vulnerable Flask + SQLite IIoT controller (`GPIO_ENABLED=1` on Raspberry Pi 3B+).
- `single-controls/` — Isolated single-control builds (`c1-diagnostics`, `c2-hashing`, `c3-ratelimit`, `c5-nodefaults`).
- `hardened-twin/` — Combined hardened twin integrating C1+C2+C3+C4+C5, cookie/`SECRET_KEY` hardening, Gunicorn WSGI (`wsgi.py`), hardened `systemd` unit (`iot-device-hardened.service`), and offline automated verification suite (`verify_hardened_twin.py`).
- `mitigation/` — Read-only SQLite detector (`iot-detect.py`, rules R1/R2) and timed recovery script (`iot-recover.sh`).
- `harnesses/` — Frozen attack suites (`attack-iot-v1.sh` `09b94799…`, `attack-iot-v2.sh` `259f8706…`), Series B 30 s HTTP burst (`attack-avail-stress.py`), out-of-band 2 s availability observer (`probe_loop_2s.py` + `iiot-probe-2s.service`), zero-dependency `AF_PACKET` PCAP capture (`pcap_capture.py`), invariant checker (`check.sh`), and runners (`run-series-a.sh`, `run-series-b.sh`, `run-benign-churn-2s.sh`).
- `audit/` — Relative-path analysis and automated evidence-audit scripts (`analyze_series_ab.py`, `audit_elsevier_evidence.py`, legacy 15 s `paper-evidence-audit.py`).
- `figures/` — Vector PDF figure generators (`gen_paper_figures.py`, `gen_paper_figures_results.py`).
- `hardware/` — Physical GPIO and isolated 5 V/2 A actuator PSU wiring schematic (`pi3-hardware-wiring-schematic.pdf`).
- `docs/` — Dated preregistration and amendments (`preregistration.md`).
- `data/` — Complete underlying research dataset for the 24 h 2 s quiet baseline, 2 s benign-churn session, and all 50 Series A/B runs (see [`data/README.md`](data/README.md)).

## Reproducing All 50-Run Results & Automated Evidence Audit

No external Python packages are required (standard library only):

```bash
python3 audit/analyze_series_ab.py
python3 audit/audit_elsevier_evidence.py
```

`analyze_series_ab.py` recomputes every Series A stage outcome, mitigation clock, and Series B latency/handled-request metric (including 10,000-resample bootstrap 95% CIs, `seed=42`) directly from `data/observer-2s/`, `data/series-a/`, `data/series-b/`, `data/attack-runs/`, and `data/pcap-manifest.tsv`, writing `data/series-ab-summary-2026-12-03.json`. `audit_elsevier_evidence.py` asserts every headline figure and exits `0` (`EVIDENCE AUDIT PASS`).

## Quick Offline Verification (Hardened Twin)

```bash
python3 -m venv .venv && .venv/bin/pip install "Flask>=3.1,<4"
.venv/bin/python hardened-twin/verify_hardened_twin.py
```

All builds and attack harnesses include an explicit lab-network scope guard and are intended strictly for isolated testbed research.
