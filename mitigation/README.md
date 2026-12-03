# Mitigation measurement layer (2026-12-01)

The mitigation phase asks whether **detection, evidence, and recovery work while
the attack succeeds**. It is separate from the prevention phase (per-control
hardening, `../controls.md`).

**Measured 2026-12-01:** five valid repetitions, MTTD median 9.35 s, restore
1.78 s, detection → healthy median 7.88 s. Full report:
`reports/mitigation-2026-12-01.md`.

## Target state

| Item | Value |
|---|---|
| Application build | Deployed vulnerable build, hash `ff82ba43…` (`iot_device/routes.py`) |
| Service | `iot-device.service`, `iotdev`, port 8080 |
| Events table | `0` rows, `sqlite_sequence.seq = 264` → next row id ≥ 265 |
| Zero-denominator snapshot | `/var/backups/iot-device/bagian-c/zero-denominator-20261201T051445Z.txt` |
| Known-good backup | `/var/backups/iot-device/bagian-c/known-good-20261201T051445Z.db` |
| Boot id | `fc9963a3-fd0b-4bef-905c-c825bc09a1b4` |
| Gate | `throttled=0x0`, `55.8 °C`, `uv_1h=0`, both services active |

The prevention control build is staged at
`/var/backups/iot-device/bagian-c/routes.control.8ff55187.py`; it is **not**
installed, so the attack chain still reaches its final stage.

## Detection

`iot-detect.py` runs as `iot-detector.service` (root, enabled, `Nice=5`),
reading the events table read-only once per second and appending JSON lines to
`/var/log/iot-detector/detections.jsonl` (root-owned, not writable by `iotdev`).

| Rule | Definition | Use |
|---|---|---|
| **R1** | `diagnostics` event whose detail contains a shell metacharacter (`;` `&` `\|` `` ` `` `$` `<` `>`) — command execution attempt | **Primary detection; MTTD is computed on R1** |
| **R2** | ≥ 5 `login_fail` from one source IP within 30 s | Descriptive only; hydra retries inflate the count |

Functional check: a loopback injection fired from the T450
(`192.168.100.123`) at 05:14:31Z was logged as R1 at 05:14:32.185Z. Detection
latency is **≈ 1–2 s**, bounded by the 1 s poll and the 1 s event-timestamp
resolution.

## Recovery

`iot-recover.sh <known-good.db>` stops the service, restores the backup, clears
WAL files, restarts, waits for `/health`, and prints
`recovery_start`, `recovery_complete`, `seconds`, `healthy`, `events`.

Two drills on 2026-12-01: 1.79 s and 1.80 s to a healthy service with `events=0`.
Recovery is therefore bounded below by service startup, not by the restore copy.

## Metric definitions

- **E** — data-impact response: the injection returns the credential table.
- **t₀** — first network step of the frozen suite (recon artifact timestamp).
- **Event end** — last target event of the run.
- **MTTD** — R1 `detected_utc` − t₀, in seconds, per run.
- **MTTR** — `recovery_complete` − R1 `detected_utc`. This includes the evidence-capture step, which must precede the restore because the restore wipes the events table. Report the restore action time (1.78 s) separately.
- **Coverage** — recorded attempts / scheduled probes; a missing sample is not downtime.

## Per-run protocol

1. Confirm `./scripts/run-check.sh` returns `OVERALL GATE: PASS`, `throttled=0x0`.
2. Archive and delete the events rows; write the zero-denominator snapshot with the post-delete sequence value.
3. Run the frozen suite once (`09b94799…`), 300 s guard gap before and after.
4. After the suite: copy `detections.jsonl` and the events rows off-host, run `iot-recover.sh` with the current known-good backup.
5. Repeat until five valid runs; a run is excluded only under the preregistered rules (power/thermal gate, or an unexplained instrumentation failure).

## Documented deviations (2026-12-01)

- `temp_soft_limit` raised from the firmware default of 60 °C to 80 in
  `/boot/firmware/config.txt` (firmware clamps the reported value to 70). The
  preregistered thermal gate is 65 °C; the 60 °C soft limit would throttle
  below that gate and set a sticky history bit that excludes every later run in
  the same boot. Original file kept as `config.txt.bak-20261201`. No throttling
  was observed in the 48 h baseline or Bagian B, so this changes no recorded
  outcome.
- The detector is a host-side layer. It cannot provide an out-of-host record on
  its own; the T450 probe series and the pulled archives remain the independent
  evidence. No network capture exists.
