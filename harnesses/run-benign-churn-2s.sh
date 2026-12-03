#!/usr/bin/env bash
# run-benign-churn-2s.sh — Execute the 4 preregistered benign-churn controls
# under the 2 s observer (Amendment 2026-12-02 (5)), with 300 s guard gaps.
set -uo pipefail

SSH_OPTS=(-F /dev/null -o BatchMode=yes -o ConnectTimeout=8
          -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no)
PI=(ssh "${SSH_OPTS[@]}" -i "$HOME/.ssh/id_ed25519_pi" pi@192.168.100.236)
T450=(ssh "${SSH_OPTS[@]}" -i "$HOME/.ssh/id_ed25519_t450" ftxslyr_@192.168.100.123)

GAP=${GAP:-300}
LOG="$HOME/iiot-monitoring/logs/benign-churn-2s-$(date -u +%Y%m%d).log"
mkdir -p "$(dirname "$LOG")"

ts() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }
log() { printf '%s | %s\n' "$(ts)" "$*" | tee -a "$LOG"; }

wait_health() {
  for _ in $(seq 1 120); do
    code=$("${T450[@]}" "curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://192.168.100.236:8080/health" 2>/dev/null || echo 000)
    if [[ "$code" == "200" ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

log "=== START BENIGN-CHURN 2S (GAP=${GAP}s) ==="
bash "$HOME/iiot-monitoring/scripts/run-check.sh" >> "$LOG" 2>&1 || { log "ABORT: precheck failed"; exit 1; }
log "PRECHECK PASS"

# Control 1: Service restart
log "CONTROL1_START service_restart"
"${PI[@]}" 'sudo -n systemctl restart iot-device' >> "$LOG" 2>&1
log "CONTROL1_END service_restart"
wait_health && log "CONTROL1_VERIFIED service_restart /health=200" || log "CONTROL1_WARN health timeout"

log "GUARD_GAP ${GAP}s"
sleep "$GAP"

# Control 2: SQLite DB backup
log "CONTROL2_START db_backup"
"${PI[@]}" 'sudo -n install -d -m 0700 /var/backups/iot-device && sudo -n sqlite3 /var/lib/iot-device/iot.db ".backup /var/backups/iot-device/churn-2s-backup.db" && sudo -n sqlite3 /var/backups/iot-device/churn-2s-backup.db "pragma integrity_check" && sudo -n rm -f /var/backups/iot-device/churn-2s-backup.db' >> "$LOG" 2>&1
log "CONTROL2_END db_backup"

log "GUARD_GAP ${GAP}s"
sleep "$GAP"

# Control 3: Pi reboot
log "CONTROL3_START pi_reboot"
"${PI[@]}" 'sudo -n nohup bash -c "sleep 1; reboot" >/dev/null 2>&1 &' || true
sleep 15
for _ in $(seq 1 90); do
  if "${PI[@]}" 'echo up' >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
wait_health && log "CONTROL3_VERIFIED pi_reboot /health=200" || log "CONTROL3_WARN health timeout"
hermes=$("${PI[@]}" 'systemctl --user is-active hermes-gateway' 2>/dev/null || echo unknown)
pi_boot=$("${PI[@]}" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null || echo unknown)
log "CONTROL3_END pi_reboot hermes=$hermes boot_id=$pi_boot"

log "GUARD_GAP ${GAP}s"
sleep "$GAP"

# Control 4: Non-kernel package maintenance (apt index update)
log "CONTROL4_START package_maint"
"${PI[@]}" 'sudo -n apt-get update -qq' >> "$LOG" 2>&1
log "CONTROL4_END package_maint"

log "TAIL_GUARD_GAP ${GAP}s"
sleep "$GAP"

bash "$HOME/iiot-monitoring/scripts/run-check.sh" >> "$LOG" 2>&1 || log "WARN: postcheck non-zero"
bash "$HOME/iiot-monitoring/scripts/pull.sh" >> "$LOG" 2>&1 || log "WARN: pull failed"
log "=== DONE BENIGN-CHURN 2S ==="
