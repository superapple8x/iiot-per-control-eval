#!/usr/bin/env bash
# run-series-a.sh — Series A runner (suite v2, 2 s observer, PCAP capture,
# decomposed recovery clocks, optional T450-side liveness checks).
#
# Records millisecond UTC timestamps for:
#   SUITE_START, SUITE_END, COLLECT_START, COLLECT_END
# paired with iot-recover.sh recovery_start / recovery_complete.
#
# Usage:
#   PREFIX=sa-vuln OUT=data/series-a/vuln bash scripts/run-series-a.sh
#   PREFIX=sa-c5 LIVENESS=1 LIVENESS_USER=admin LIVENESS_PASS=<pw> bash scripts/run-series-a.sh
set -uo pipefail

SSH_OPTS=(-F /dev/null -o BatchMode=yes -o ConnectTimeout=8
          -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no)
T450=(ssh "${SSH_OPTS[@]}" -i "$HOME/.ssh/id_ed25519_t450" ftxslyr_@192.168.100.123)
PI=(ssh "${SSH_OPTS[@]}" -i "$HOME/.ssh/id_ed25519_pi" pi@192.168.100.236)

RUNS=${RUNS:-5}
GAP=${GAP:-300}
LEAD=${LEAD:-300}
PREFIX=${PREFIX:-series-a}
OUT=${OUT:-$HOME/iiot-monitoring/data/series-a/$PREFIX}
LOG=${LOG:-$HOME/iiot-monitoring/logs/$PREFIX-$(date -u +%Y%m%d).log}
LIVENESS=${LIVENESS:-0}
LIVENESS_USER=${LIVENESS_USER:-admin}
LIVENESS_PASS=${LIVENESS_PASS:-admin}
RECOVER=${RECOVER:-1}

mkdir -p "$OUT"
printf 'run\tname\tnext_id\tsuite_rc\tevents\tmax_id\tdetections\tgate_after\trecovery_s\tpcap_pkts\tliveness\n' > "$OUT/runs.tsv"

log() { printf '%s | %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*" | tee -a "$LOG"; }
die() { log "ABORT: $*"; exit 1; }

precheck() {
  local out rc
  out=$(bash "$HOME/iiot-monitoring/scripts/run-check.sh" 2>&1); rc=$?
  printf '%s\n' "$out" >> "$LOG"
  [[ $rc -eq 0 ]] || die "gate failed ($1)"
  log "gate PASS ($1)"
}

pi_zero() {
  "${PI[@]}" 'sudo -n bash -s' -- "$1" <<'EOF'
set -euo pipefail
name=$1
d=/var/backups/iot-device/bagian-c/$name
db=/var/lib/iot-device/iot.db
install -d -m 0700 "$d"
if [[ $(sqlite3 "$db" 'select count(*) from events') -gt 0 ]]; then
  sqlite3 -header -csv "$db" 'select * from events order by id' > "$d/events-stale.csv"
fi
sqlite3 "$db" 'delete from events'
seq=$(sqlite3 "$db" "select coalesce((select seq from sqlite_sequence where name='events'),0)")
sqlite3 "$db" ".backup '$d/known-good.db'"
chmod 0600 "$d/known-good.db"
echo "NEXT_ID=$((seq+1))"
EOF
}

run_suite_with_pcap() {
  "${T450[@]}" 'bash -s' -- "$1" <<'EOF'
set -uo pipefail
name=$1
cd "$HOME/attack" || exit 1
export OUT_RECON="runs/recon/$name"
export OUT_DIR="runs/attack/$name"
pcap_dir="$HOME/attack/runs/pcap"
pcap_file="$pcap_dir/$name.pcap"
pcap_log="$pcap_dir/$name.pcap.log"
pcap_pid="$pcap_dir/$name.pid"
mkdir -p "$OUT_RECON" "$OUT_DIR" "$pcap_dir"

sudo -n /usr/bin/python3 "$HOME/observer/bin/pcap_capture.py" \
  --iface wlan0 --host 192.168.100.236 --port 8080 \
  --out "$pcap_file" --pidfile "$pcap_pid" >"$pcap_log" 2>&1 &
cap_wrapper_pid=$!
sleep 0.6

echo "SUITE_START=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
bash bin/attack-iot.sh --yes
rc=$?
echo "SUITE_END=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
echo "SUITE_RC=$rc"

sleep 0.5
if [[ -f "$pcap_pid" ]]; then
  sudo -n kill -TERM "$(cat "$pcap_pid")" 2>/dev/null || true
fi
wait "$cap_wrapper_pid" 2>/dev/null || true
sudo -n chown ftxslyr_:ftxslyr_ "$pcap_file" 2>/dev/null || true
cat "$pcap_log"
exit "$rc"
EOF
}

pi_collect() {
  "${PI[@]}" 'sudo -n bash -s' -- "$1" "$2" <<'EOF'
set -euo pipefail
name=$1; lines=$2
d=/var/backups/iot-device/bagian-c/$name
db=/var/lib/iot-device/iot.db
echo "COLLECT_START=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
sqlite3 -header -csv "$db" 'select * from events order by id' > "$d/events.csv"
maxid=$(sqlite3 "$db" 'select coalesce(max(id),0) from events')
for _ in $(seq 1 24); do
  lid=$(cat /var/lib/iot-detector/last_id 2>/dev/null || echo 0)
  [[ ${lid:-0} -ge $maxid ]] && break
  sleep 0.25
done
tail -n "+$((lines+1))" /var/log/iot-detector/detections.jsonl > "$d/detections.jsonl"
echo "COLLECT_END=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
echo "EVENTS_ROWS=$(sqlite3 "$db" 'select count(*) from events')"
echo "MAX_ID=$maxid"
echo "DETECTIONS=$(( $(wc -l < /var/log/iot-detector/detections.jsonl) - lines ))"
EOF
}

t450_liveness() {
  "${T450[@]}" 'bash -s' -- "$LIVENESS_USER" "$LIVENESS_PASS" <<'EOF'
set -uo pipefail
u=$1; p=$2
h=$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 http://192.168.100.236:8080/health || echo 000)
jar=$(mktemp)
csrf=$(curl -s --max-time 4 -c "$jar" http://192.168.100.236:8080/login | sed -n 's/.*name="csrf_token"[^>]*value="\([^"]*\)".*/\1/p' | head -1)
if [[ -n "$csrf" ]]; then
  l=$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 -b "$jar" -c "$jar" \
    --data-urlencode "username=$u" --data-urlencode "password=$p" --data-urlencode "csrf_token=$csrf" \
    http://192.168.100.236:8080/login || echo 000)
else
  l=$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 -b "$jar" -c "$jar" \
    --data-urlencode "username=$u" --data-urlencode "password=$p" \
    http://192.168.100.236:8080/login || echo 000)
fi
rm -f "$jar"
echo "health=${h},login=${l}"
EOF
}

pi_recover() {
  "${PI[@]}" 'sudo -n bash -s' -- "$1" <<'EOF'
set -euo pipefail
name=$1
d=/var/backups/iot-device/bagian-c/$name
/usr/local/sbin/iot-recover.sh "$d/known-good.db" | tee -a "$d/recovery.log"
EOF
}

pi_gate() {
  "${PI[@]}" 'echo "$(vcgencmd get_throttled) $(vcgencmd measure_temp)"'
}

log "start: runs=$RUNS gap=${GAP}s lead=${LEAD}s out=$OUT liveness=$LIVENESS"
if [[ $LEAD -gt 0 ]]; then
  log "lead-in gap ${LEAD}s"
  sleep "$LEAD"
fi

for n in $(seq 1 "$RUNS"); do
  name="$PREFIX-$n-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$OUT/$name"
  log "== run $n: $name =="

  precheck "before run $n"
  zero_out=$(pi_zero "$name") || die "zeroing failed for $name"
  next_id=$(sed -n 's/^NEXT_ID=//p' <<<"$zero_out")
  det_lines=$("${PI[@]}" 'sudo -n sh -c "wc -l < /var/log/iot-detector/detections.jsonl 2>/dev/null || echo 0"')
  log "run $n next_event_id=$next_id detector_lines=$det_lines"

  suite_out=$(run_suite_with_pcap "$name" 2>&1); suite_rc=$?
  printf '%s\n' "$suite_out" | tee "$OUT/$name/suite.log" >> "$LOG"
  pcap_pkts=$(sed -n 's/.*packets=\([0-9]*\).*/\1/p' <<<"$suite_out" | tail -1)
  log "run $n suite rc=$suite_rc pcap_pkts=${pcap_pkts:-0}"

  collect_out=$(pi_collect "$name" "$det_lines")
  printf '%s\n' "$collect_out" | tee "$OUT/$name/collect.log" >> "$LOG"
  events=$(sed -n 's/^EVENTS_ROWS=//p' <<<"$collect_out")
  max_id=$(sed -n 's/^MAX_ID=//p' <<<"$collect_out")
  detections=$(sed -n 's/^DETECTIONS=//p' <<<"$collect_out")

  live="n/a"
  if [[ $LIVENESS -eq 1 ]]; then
    live=$(t450_liveness)
    log "run $n liveness: $live"
  fi

  rec_s="n/a"
  if [[ $RECOVER -eq 1 ]]; then
    recover_out=$(pi_recover "$name")
    printf '%s\n' "$recover_out" | tee -a "$LOG"
    rec_s=$(sed -n 's/.*seconds=\([0-9.]*\).*/\1/p' <<<"$recover_out" | tail -1)
    "${PI[@]}" "sudo -n cat /var/backups/iot-device/bagian-c/$name/recovery.log" > "$OUT/$name/recovery.log"
  fi

  gate=$(pi_gate)
  log "run $n gate after recovery: $gate"

  "${PI[@]}" "sudo -n cat /var/backups/iot-device/bagian-c/$name/events.csv" > "$OUT/$name/events.csv"
  "${PI[@]}" "sudo -n cat /var/backups/iot-device/bagian-c/$name/detections.jsonl" > "$OUT/$name/detections.jsonl"
  bash "$HOME/iiot-monitoring/scripts/pull.sh" >> "$LOG" 2>&1 || log "WARN: pull after run $n failed"

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$n" "$name" "$next_id" "$suite_rc" "$events" "$max_id" "$detections" "$gate" "$rec_s" "${pcap_pkts:-0}" "$live" \
    >> "$OUT/runs.tsv"

  if [[ $n -lt $RUNS ]]; then
    log "guard gap ${GAP}s"
    sleep "$GAP"
  fi
done

log "tail guard gap ${GAP}s"
sleep "$GAP"
precheck "final"
bash "$HOME/iiot-monitoring/scripts/pull.sh" >> "$LOG" 2>&1 || log "WARN: final pull failed"
log "DONE"
