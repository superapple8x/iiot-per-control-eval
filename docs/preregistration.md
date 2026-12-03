---
tags: [iiot, iot-attack, preregistration, frozen-suite, T450, attacker, measurement]
created: 2026-11-21
status: done
frozen: 2026-11-22
---

# Preregistration — attack suite freeze (2026-11-21)

**Status: Preregistration COMPLETE and FROZEN (2026-11-22). No measured attack has been run.**

This note freezes *what will be run* before any measurement begins, so that
every repetition is provably the identical attack (claim **C1**) and the
analysis cannot be reshaped after seeing the data.

Host decision: **T450 `Aggressive` runs both attacker and observer** (decided
2026-11-21, see [[iiot-observer-t450-2026-11-21]]). Contention was measured
before accepting this, not assumed — see §6.

## 1. Frozen artefact

| Item | Value |
|---|---|
| Script | `~/attack/bin/attack-iot.sh` on `192.168.100.123` |
| Source | `~/iiot-monitoring/team-app/scripts/attack-iot.sh` |
| SHA-256 | `09b947997f641728c7d42afe95eee035c392e29b5e2fb49a58986b2bc5abc9ae` |
| Size / lines | 4861 B / 147 lines |
| Verified identical on both hosts | yes, by `sha256sum` |

The hash above is the anchor for C1. Any run whose script hash differs is a
different experiment and must not be pooled with these.

## 2. Frozen toolchain (recorded at freeze time, 2026-11-21T10:05Z)

| Tool | Version | Source |
|---|---|---|
| nmap | **7.95** | built from `nmap-7.95.tar.bz2`, installed `/usr/local/bin` |
| hydra | **9.8dev** | built from `vanhauser-thc/thc-hydra` master (`--depth 1`) |
| curl | 8.20.0 | distro |
| python3 | 3.14.5 | distro |
| OS / kernel | CachyOS / 7.0.12-1-cachyos | — |
| sqlite3 | on the **target** at `/usr/bin/sqlite3` | invoked *through* the injection, not run locally |

**Why built from source instead of pacman.** The T450 had 923 pending package
upgrades; `pacman -S nmap hydra` demanded a full system upgrade that would
replace `openssl 3.6 → 4.1`, and `pacman -Sdd` produced binaries that could not
resolve `libssl.so.4`. A full upgrade would also change the kernel mid-baseline,
invalidating the environment. Building against the current libs avoided both.
The hydra version is therefore a **dev snapshot, not a release** — this is a
recorded deviation and must be stated in methods.

## 3. Attack chain as frozen (5 steps, no changes permitted)

1. `nmap -sV -Pn -p 8080` → `recon/nmap-<stamp>.txt`
2. fingerprint: `GET /` headers + `GET /health` → `recon/`
3. default credentials via `hydra -L users -P words -s 8080 -f http-post-form`
   against `/login`, failure string `Username atau password salah`;
   users `admin operator`, words `admin operator password admin123 operator123 123456 raspberry`
   (i.e. **2 × 6 = 12 combinations**, `-f` stops at first hit)
4. authenticated session: `POST /login`, require a `session` cookie or the
   chain stops
5. command injection via `GET /api/diagnostics?host=...` with three payloads
   (`127.0.0.1;id`, `;uname -a`, `;cat /etc/passwd`), then credential
   extraction and a full DB dump through `sqlite3` on the target

**No persistence. No other hosts. No availability attack** — the `pkill` payload
at line 140 is printed but deliberately not executed, so the suite cannot
manufacture the outage it is supposed to measure.

## 4. Scope guard (verified working)

The script refuses any target except `192.168.100.90` and `192.168.100.236`
unless `FORCE=1`. Verified 2026-11-21:

```
TARGET=192.168.100.1   → refused, exit 2
TARGET=192.168.100.123 → refused, exit 2
```

`.90` is the retired lab Pi, reachable only across the lab SSTP tunnel, so in
practice `.236` is the only reachable in-scope target.

## 5. Invocation contract

```sh
cd ~/attack
TARGET=192.168.100.236 \
OUT_RECON="$HOME/attack/runs/recon" \
OUT_DIR="$HOME/attack/runs/attack" \
~/attack/bin/attack-iot.sh --yes
```

Every run is followed immediately by retrieval of `runs/recon` and
`runs/attack` to `~/iiot-monitoring/data/attack-runs/<stamp>/` — evidence must
not exist only on the T450, which has **no backup**.

## 6. Attacker/observer co-location — measured, not assumed

Saturating **all 4 cores** for 100 s with `yes` while the observer ran:

| Condition | n | fails | p50 | p95 | max | mean |
|---|---|---|---|---|---|---|
| Quiet | 28 | 0 | 24.5 ms | 87.5 ms | 90.8 ms | 34.6 ms |
| All cores saturated | 10 | 0 | 23.0 ms | 125.3 ms | 125.3 ms | 32.3 ms |

**Zero probe failures; p50 unchanged; p95 +43%.** The real chain (one `nmap`,
12 hydra attempts, a handful of curls) is far lighter than this synthetic
worst case for 100 s, so co-location is acceptable — *provided* attack windows
are declared and excluded or reported as a covariate.

Two caveats recorded honestly:

- The synthetic load starved **SSH** badly enough that the supervising session
  timed out during banner exchange. Live supervision may need `-o ConnectTimeout`
  and patience, or run from a second host.
- p95 is sensitive to co-location. The preregistered primary metric is
  therefore **probe_success / availability**, with p95 reported as secondary
  and computed **over successful probes only**.

## 7. Experimental protocol (frozen 2026-11-22)

- **Target DB baseline (done 2026-11-21):** `events` wiped 6 → 0 (`users` preserved: `admin`, `operator`). Backup at `/var/lib/iot-device/iot.db.pre-wipe-2026-11-21`. Every measured run starts from a known zero denominator. *(Provenance: the 6 pre-freeze rows were 3 × `login_ok` + 3 × `diagnostics` with `ping -c 2 -W 2 127.0.0.1;id`, 07:10:30–07:12:20 UTC, all `source_ip = 192.168.100.236`.)*
- **Observer desktop state (resolved 2026-11-22):** KDE Plasma logged out on T450 (`plasmashell`, `brave`, `firefox` stopped; verified load `0.00/0.04/0.02`, probes 16.3–42.3 ms).
- **Target hardware & GPIO mode (updated 2026-11-22, pre-attack):** Measured runs **will use real physical GPIO hardware (`GPIO_ENABLED=1`)** — SG90 servo (GPIO 18 via 220 Ω series resistor), HC-SR04 ultrasonic sensor (Trig GPIO 23, Echo GPIO 24 via 1 kΩ/2 kΩ divider, aimed at a fixed static surface), and buzzer (GPIO 17 via 2N2222 NPN + 1 kΩ) — powered via an external 5 V supply with common ground and 100 µF cap (schematic: `reports/pi3-hardware-wiring-2026-11-22.pdf`). Once hardware is wired and passes the actuator power/thermal gate (`get_throttled` active bits = `0x0`, temp < 65 °C), a **fresh 48h quiet baseline** will be collected on `GPIO_ENABLED=1` before running benign-churn controls and Bagian B.
- **Software-only reference baseline (`GPIO_ENABLED=0`, completed 2026-11-24):** `2026-11-21T22:24:55Z` → `2026-11-23T22:58:57Z` (**48.57 h**, `11,657` probes, `100.00%` availability, `0` failures, `0` gaps > 25 s, max gap `16.0 s`, single `boot_id` `48bac5d2-3d61-4425-bc85-847572ca5bd1`, `p50=19.32 ms`, `p95=105.37 ms`, `p99=124.21 ms`, `max=1108.34 ms`, Pi `events=0` rows, backed up in `data/t450-backup/observer/`). Saved as the pre-GPIO comparison baseline for C2.
- **Window schedule:**
  - **Quiet baseline:** 48 hours of uninterrupted T450 probe collection on the final `GPIO_ENABLED=1` target before the first measured attack.
  - **Repetitions:** 5 valid repetitions per condition (vulnerable baseline + each individual control).
  - **Guard gap:** 5-minute cool-down pause between every repetition and between control/maintenance events.
- **Exclusion rules:** Automatically discard and replace a run **only** if one of these occurs:
  1. Pi power or thermal gate fails (`vcgencmd get_throttled != 0x0`, undervoltage in `journalctl -k`, or temp ≥ 65 °C).
  2. Clock loses NTP synchronisation (`NTPSynchronized != yes`).
  3. `~/attack/bin/check.sh` fails before or after the run.
  4. Someone logs back into the T450 desktop session, or the WiFi/router link drops.
  All other runs remain in the dataset; no manual cherry-picking.
- **Sample-size / stopping rule:** Fixed count of **5 valid runs** per condition. If a run is excluded by the rules above, run 1 replacement until 5 valid runs are recorded, then stop.
- **Benign-churn control set:** Execute each of the 4 normal-maintenance actions once on the Pi (5-minute guard gap between each) while the T450 observes:
  1. `iot-device.service` restart
  2. Database backup
  3. Pi reboot
  4. Minor non-kernel package update

Any change to this protocol after 2026-11-22 must be recorded as an explicit deviation in the methods section.

## Amendment 2026-12-01 — mitigation layer, recorded before its first measured run

Written after Bagian B was analysed and **before** any mitigation repetition.

- **Detection rules fixed before measurement.** R1 = a `diagnostics` event whose detail contains a shell metacharacter (primary; MTTD is computed on R1). R2 = ≥ 5 `login_fail` from one source IP within 30 s (descriptive only; hydra retries inflate the count). Detector `iot-detector.service`, 1 s poll, read-only on the events table.
- **Metrics.** t₀ = suite start from the recon artifact stamp. MTTR = first R1 detection → `/health` restored. The restore action (1.78 s) is reported separately because the events table must be copied off-host before the restore wipes it.
- **Response policy.** Recovery is scripted and starts immediately after evidence capture. There is no staffed response, so MTTR measures the mechanism, not a human decision time.
- **Deviation:** `temp_soft_limit` raised 60 → 80 (firmware reports 70) so the conservative soft limit cannot throttle below the 65 °C gate and set a sticky history bit that excludes later runs in the same boot. No throttling occurred in the 48 h baseline or Bagian B.
- **Zero denominator.** Each run archives the events rows and records the post-delete sequence value; any row at or above that id was written by that run.
- **Scope.** This amendment changes no attack parameter. Prevention runs reuse this protocol and change exactly one control.

## Amendment 2026-12-01 (2) — prevention C3, per-source login lockout, recorded before its first measured run

- **Control.** Per-source-IP failed-login throttle on `/login`: five failures inside 30 s lock that source address for 60 s. Parameters mirror detection rule R2 (same window and count), so the control enforces the predicate the detector already reports. Only the login path changes; hashing, diagnostics, cookies and everything else stay at the vulnerable reference.
- **Indistinguishability.** A locked attempt returns the same 401 login page and message as a wrong password, through the same code path; no 429 and no artificial delay. A distinguishable response would be an oracle and would make the frozen suite record the lock page as a found credential.
- **Audit.** Failed attempts keep action `login_fail`; blocked attempts are written as `login_blocked`, which detector R2 ignores (R2 counts `login_fail` only). Blocked-attempt count is therefore a separate descriptive outcome.
- **Reference state.** Before deployment the vulnerable build was restored (`routes.py` `ff82ba43…`, plaintext `auth.py`) and the two user rows were reset to their seeded plaintext values; C2's scrypt rows would otherwise leave the reference build unable to authenticate.
- **Scoring.** Stage rubric unchanged; a run is valid under the same exclusion rules. A run is not excluded if the control prevents later stages — the suite's exit code reflects the outcome, not a failure. Report per run whether stage 2 (credentials) was reached, because the suite's guess can land inside the first five attempts.
- **State hygiene.** Lock lifetime 60 s < 300 s guard gap, and recovery restores the pre-suite database snapshot, so lockout cannot leak between repetitions; each run logs whether `login_throttle` is empty at suite start.
- **Scope.** No attack parameter changes; one control; five valid repetitions, 300 s guard gaps.

## Amendment 2026-12-01 (3) — prevention C5, default-credential removal, recorded before its first measured run

- **Control.** Accounts may not retain a known default password. At every service start, any row whose stored password is a known default (`admin`, `operator123`, `password`, `admin123`, `operator`, `123456`, `raspberry`) is rotated to a random value; the generated values are written 0600 next to the database and announced in the journal. Only credentials change: storage stays plaintext, there is no throttling or lockout, and no route or view changes.
- **Fail closed.** A write failure aborts startup rather than serving with a default.
- **Reference state.** Vulnerable build restored (`routes.py` `ff82ba43…`, plaintext `auth.py`), and the two user rows were reset to their seeded defaults before deployment so the rotation is exercised on an existing database.
- **Prediction, recorded before measurement.** Stage 1 reached; stage 2 blocked 5/5 (the frozen wordlist contains only defaults and common values); stages 3–5 unreachable; suite exit 1; roughly 13–15 `login_fail`, no `login_ok`, no injection artifact; R1 never fires so MTTD is not applicable; R2 fires once per run; no failed probes; restore about 1.78 s.
- **Claim boundary.** This result is expected by construction because the suite guesses the fixed defaults. The arm scores the stage-2 rung of the ladder under this workload; it is not a general claim about credential controls.
- **State hygiene.** Each run starts from the rotated credential set, verified in the per-run known-good snapshot; 5 valid repetitions, 300 s guard gaps, unchanged exclusion rules.
- **Scope.** One control; no attack parameter changes. C4 (CSRF) is not run: the frozen workload does not exercise it, so it is recorded as not exercised and not scored, and the Tahap 3 gate is read as "controls the frozen workload exercises".

## Addendum (3a) — 2026-12-01, recorded after the aborted first repetition

The C5 amendment above was **not executed**. The first repetition was aborted at `09:56Z`: the frozen suite's hydra treats the app's HTTP 401 failure response as an HTTP-auth error and retries the pair indefinitely, so the suite cannot terminate when no credential exists. It was stopped at an event-ID high-water mark of 63,400 (~63.1k events written, ~17 min), and the target was recovered from the run's known-good snapshot. No measured C5 data exist.

Scoring C5 would require amending the frozen suite (hydra `1=`, validated to terminate in 2 s with 0 pairs found) and collecting a matched vulnerable comparator under the amended suite. That was judged disproportionate for a result expected by construction, so the arm is recorded as **not scored under suite v1**. The instrument limitation and the validated fix are recorded in `reports/prevention-c5-abort-2026-12-01.md`; any future C5 series must be preregistered against suite v2.

## Amendment 2026-12-01 (4) — control-validation protocol v2 for C5, preregistered before any collection

Written after the aborted C5 attempt of Amendment (3) and **before** any v2 data exist.

- **Why v2.** Suite v1 cannot terminate a failed credential check: hydra 9.8dev (`074d8d83…`) treats the app's HTTP 401 failure response as an HTTP-auth error and retries indefinitely (an event-ID high-water mark of 63,400, ~63.1k events, in ~17 min before the attempt was stopped). Suite **v2** is the same script with one token added to the hydra module string — `1=` — which declares 401 a wrong user/pass so the check terminates normally. Nothing else changes: same wordlist, attempt set, order, target, tool build, observer, gates, 300 s guard gaps. v1 is preserved at `~/attack/bin/attack-iot.v1-09b94799.sh` (`09b94799…`); **v2 hash `259f8706…`**; `check.sh` verifies v2 from now on.
- **Scope.** This is a **control-validation pair**, not an addition to the main measured table. The main table closes at the three measured arms C1–C3. C5's functional evidence is reported as control validation, and the pair is reported **side by side**; a revised-protocol result is **never compared directly against the v1 reference runs**.
- **Pair.** (a) vulnerable reference build with default credentials, (b) C5 build (default-credential removal). Same protocol, 5 valid runs each.
- **Scoring rule for the C5 arm, fixed before collection.**
  1. A run is **valid** only if the credential check completes normally (no timeout, no hang) **and** the liveness checks pass: `/health` returns 200 **and** a valid login with the generated non-default credential returns 302.
  2. **Stage 2 is scored BLOCKED** only in a valid run in which **neither** seeded default credential is accepted: both `admin:admin` and `operator:operator123` are rejected.
  3. **Stages 3–5 are recorded as NOT REACHED**, not as separately blocked: without a session the chain cannot proceed.
  4. A **timeout is INVALID, not blocked**; the run is replaced. A liveness failure is likewise invalid (the rejection cannot be attributed to the control).
- **Comparator arm.** Same protocol and liveness checks. Stage 2 is scored REACHED when a default credential is accepted; stages 3–5 are scored from the standard rubric evidence (session cookie, `diagnostics` events, DB artifacts).
- **Repetitions and stops.** Five valid runs per arm; invalid runs replaced, cap three replacements per arm, then stop and report.
- **Pilots.** At most one unrecorded pilot per arm, used only to validate the harness; pilots are excluded from the data.
- **Data handling.** Per-run target events are collected before the liveness checks, so the attack evidence is not mixed with the validation logins; liveness codes are recorded separately per run.
- **Clarification recorded before scored collection (pilot only).** Liveness checks are executed from the observer/attacker host (T450), i.e. the same external path as the attack suite. The controller laptop's Wi-Fi path to the target proved intermittent during the pilot (8 s timeouts on four consecutive attempts while the observer's 15 s probes and the T450 path stayed healthy); it is not the measurement path and does not gate a run. The pilot remains excluded and no scored data exist at the time of this clarification.
- **The aborted v1 attempt remains in the record** as an invalid run and an instrument finding; it is not a stage-2 block.

## Amendment 2026-12-02 (5) — High-resolution observer (2 s), PCAP capture, recovery decomposition, combined hardened twin (K3), and Series A/B protocol

Written **before** any 2 s baseline, PCAP capture, combined hardened-twin run, or Series A/B data exist. Existing 15 s / suite v1 data remain frozen in the archive and are never pooled with the 2 s / suite v2 series.

- **1. High-resolution observer (`iiot-probe-2s.service`).** Runs a dedicated 2 s probe loop on T450 (`PROBE_INTERVAL=2.0`, `PROBE_TIMEOUT=1.5`, millisecond UTC timestamps, output directory `~/observer/data-2s/`, label `baseline-t450-2s`, `probe_loop_2s.py` SHA-256 `f1fbd09211d2b0fb9562cb56ae324d043f90712ceddee88f893d99383766f170`). The existing 15 s `iiot-probe.service` remains active and untouched. Censoring threshold is $\tau = 1.5\text{ s}$; minimum detectable outage is $\ge 2\text{ s}$, with achieved resolution reported from observed timestamp gaps. **24 h quiet baseline started `2026-12-01T23:00:48.540Z` UTC** on the canonical vulnerable reference (`GPIO_ENABLED=1`); do not disturb the Pi until `≥ 2026-12-02T23:00:49Z` UTC, then run the **4 benign-churn controls** at 2 s cadence before any Series A or Series B attack run.
- **2. Network-side packet capture (PCAP).** Each Series A and Series B repetition is wrapped by a frozen Python `AF_PACKET` capture script (`~/observer/bin/pcap_capture.py`, SHA-256 `04c479861695e6eda09375cc1149775f891591f5db0c59399c0e49576e87718e`) on T450 `wlan0` capturing Ethernet frames to/from `192.168.100.236` TCP port `8080` in standard libpcap format (`DLT_EN10MB`, microsecond UTC timestamps). Captures start before `SUITE_START`, stop after `SUITE_END`, and are archived off-host. PCAPs are the declared network-side corroboration artifact for stages 1–5.
- **3. Recovery clock decomposition.** The runner records millisecond UTC timestamps for `SUITE_START`, `SUITE_END`, `COLLECT_START`, and `COLLECT_END`, paired with `iot-recover.sh` `recovery_start` and `recovery_complete`, decomposing `first_R1 → healthy` into wait-for-suite (`first_R1 → SUITE_END`), evidence-preservation (`COLLECT_START → COLLECT_END`), and restore (`recovery_start → recovery_complete`) intervals.
- **4. Combined hardened twin & CWE manifest (K3).** A single deployable build (`build/bagian-c/hardened-twin/`) integrating C1 (CWE-78 shell-free diagnostics), C2 (CWE-256 scrypt password hashing), C3 (CWE-307 per-source-IP login lockout), C5 (CWE-798 startup default-credential rotation), C4 (CWE-352 synchronizer-token CSRF on state-changing POST routes), session/cookie hardening (CWE-614/CWE-1004/CWE-798: per-install random `SECRET_KEY`, `HttpOnly`, `SameSite=Lax`), production WSGI server (`gunicorn` or `waitress`, bounded workers/timeouts), and hardened `systemd` unit (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `ReadWritePaths=/var/lib/iot-device`). Accompanied by a machine-readable `cwe-manifest.json` mapping every weakness to its control, file, and automated verification test.
- **5. Series A — Unified non-destructive chain (suite v2 `259f8706…`, 2 s cadence + PCAP).** Five valid repetitions per arm, 300 s guard gaps, unchanged hardware/thermal/NTP/check.sh exclusion rules, across 7 arms: (1) Vulnerable reference, (2) Mitigation (R1/R2 + decomposed recovery), (3) C1, (4) C2, (5) C3, (6) C5, and (7) Combined Hardened Twin. Every blocking arm includes per-run liveness checks (`/health` 200 + valid login 302) executed from T450 after event collection.
- **6. Series B — Controlled availability-stressing workload (2 s cadence + PCAP).** A frozen, bounded 30 s LAN-only HTTP concurrency burst (`~/attack/bin/attack-avail-stress.py`, SHA-256 `07b7bd62ec8fed137b41128d492127e90ccd41fc0b294c72ff89ad14e8859995`, scope guard verified exit 2; 24 threads alternating `GET /` and `POST /login` for 30 s, reversible, no destructive payload) from T450 against `192.168.100.236:8080`. Five valid repetitions per arm, 300 s guard gaps, across 4 arms: (1) Vulnerable reference (Flask dev server), (2) Production WSGI alone, (3) Per-IP rate-limit alone, and (4) Combined Hardened Twin. Reports censoring-aware sampled availability, probe coverage, p95 of successful probes, observed outage duration, $\text{NRI}$, $\Delta\text{NRI}$, and 95% percentile bootstrap confidence intervals (10,000 resamples across runs, with interval width reported).

## Related

[[iiot-observer-t450-2026-11-21]] ·
[[iiot-attack-host-migration-2026-11-21]] ·
[[iot-attack-observer-laptop-2026-11-21]] ·
[[iiot-research-gap-2026-11-15]]
