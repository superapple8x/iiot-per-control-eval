#!/usr/bin/env bash
# run-series-b.sh — Series B runner (30 s availability-stress burst, 2 s observer,
# PCAP capture, 5 valid runs, 300 s guard gaps).
#
# Usage:
#   PREFIX=sb-vuln OUT=data/series-b/vuln bash scripts/run-series-b.sh
set -uo pipefail

SSH_OPTS=(-F /dev/null -o BatchMode=yes -o ConnectTimeout=8
          -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no)
T450=(ssh "${SSH_OPTS[@]}" -i "$HOME/.ssh/id_ed25519_t450" ftxslyr_@192.168.100.123)
PI=(ssh "${SSH_OPTS[@]}" -i "$HOME/.ssh/id_ed25519_pi" pi@192.168.100.236)

RUNS=${RUNS:-5}
GAP=${GAP:-300}
LEAD=${LEAD:-300}
DURATION=${DURATION:-30}
CONCURRENCY=${CONCURRENCY:-24}
PREFIX=${PREFIX:-series-b}
OUT=${OUT:-$HOME/iiot-monitoring/data/series-b/$PREFIX}
LOG=${LOG:-$HOME/iiot-monitoring/logs/$PREFIX-$(date -u +%Y%m%d).log}

mkdir -p "$OUT"
printf 'run\tname\tstart_utc\tend_utc\tstress_rc\tpcap_pkts\tgate_after\n' > "$OUT/runs.tsv"

log() { printf '%s | %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*" | tee -a "$LOG"; }
die() { log "ABORT: $*"; exit 1; }

precheck() {
  local out rc
  out=$(bash "$HOME/iiot-monitoring/scripts/run-check.sh" 2>&1); rc=$?
  printf '%s\n' "$out" >> "$LOG"
  [[ $rc -eq 0 ]] || die "gate failed ($1)"
  log "gate PASS ($1)"
}

pi_gate() {
  "${PI[@]}" 'echo "$(vcgencmd get_throttled) $(vcgencmd measure_temp)"'
}

run_stress_with_pcap() {
  "${T450[@]}" 'bash -s' -- "$1" "$DURATION" "$CONCURRENCY" <<'EOF'
set -uo pipefail
name=$1; dur=$2; conc=$3
pcap_dir="$HOME/attack/runs/pcap"
stress_dir="$HOME/attack/runs/stress"
pcap_file="$pcap_dir/$name.pcap"
pcap_log="$pcap_dir/$name.pcap.log"
pcap_pid="$pcap_dir/$name.pid"
mkdir -p "$pcap_dir" "$stress_dir"

sudo -n /usr/bin/python3 "$HOME/observer/bin/pcap_capture.py" \
  --iface wlan0 --host 192.168.100.236 --port 8080 \
  --out "$pcap_file" --pidfile "$pcap_pid" >"$pcap_log" 2>&1 &
cap_wrapper_pid=$!
sleep 0.6

echo "STRESS_START=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
/usr/bin/python3 "$HOME/attack/bin/attack-avail-stress.py" \
  --target 192.168.100.236 --port 8080 \
  --duration "$dur" --concurrency "$conc" \
  --out "$stress_dir/$name.json" --yes
rc=$?
echo "STRESS_END=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
echo "STRESS_RC=$rc"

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

log "start Series B: runs=$RUNS gap=${GAP}s lead=${LEAD}s dur=${DURATION}s conc=${CONCURRENCY} out=$OUT"
if [[ $LEAD -gt 0 ]]; then
  log "lead-in gap ${LEAD}s"
  sleep "$LEAD"
fi

for n in $(seq 1 "$RUNS"); do
  name="$PREFIX-$n-$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$OUT/$name"
  log "== run $n: $name =="

  precheck "before run $n"
  out_txt=$(run_stress_with_pcap "$name" 2>&1); rc=$?
  printf '%s\n' "$out_txt" | tee "$OUT/$name/stress.log" >> "$LOG"
  s_start=$(sed -n 's/^STRESS_START=//p' <<<"$out_txt" | tail -1)
  s_end=$(sed -n 's/^STRESS_END=//p' <<<"$out_txt" | tail -1)
  pcap_pkts=$(sed -n 's/.*packets=\([0-9]*\).*/\1/p' <<<"$out_txt" | tail -1)
  gate=$(pi_gate)
  log "run $n rc=$rc pcap_pkts=${pcap_pkts:-0} gate=$gate"

  bash "$HOME/iiot-monitoring/scripts/pull.sh" >> "$LOG" 2>&1 || log "WARN: pull after run $n failed"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$n" "$name" "$s_start" "$s_end" "$rc" "${pcap_pkts:-0}" "$gate" \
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
