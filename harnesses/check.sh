#!/usr/bin/env bash
# check.sh — assert the experiment's invariants and FAIL LOUDLY.
# Same role as ~/thesis/lab.sh on derry-server: one command that tells you
# whether the host is still a valid measurement instrument.
#
# Exit 0 = all invariants hold. Exit 1 = something is wrong; read the FAIL lines.
set -uo pipefail

FAILED=0
WARNED=0

ok()   { printf '  OK    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; WARNED=$((WARNED+1)); }
bad()  { printf '  FAIL  %s\n' "$*"; FAILED=$((FAILED+1)); }

FROZEN_SHA="259f87060689ad790bb64f2fccff531a818b06fd68f0683e1c14410d0b0ebf9c"
TARGET="192.168.100.236:8080"

echo "== 1. observer service =="
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
if systemctl --user is-active --quiet iiot-probe.service; then
  ok "iiot-probe.service active"
else
  bad "iiot-probe.service NOT active"
fi
if systemctl --user is-enabled --quiet iiot-probe.service; then
  ok "iiot-probe.service enabled"
else
  bad "iiot-probe.service not enabled (will not survive reboot)"
fi

echo "== 2. clock (rows must never carry an unsynced timestamp) =="
if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = "yes" ]; then
  ok "NTP synchronised"
else
  bad "clock NOT NTP-synchronised — probe loop will refuse to sample"
fi

echo "== 3. data freshness =="
LATEST=$(ls -t "$HOME"/observer/data/probe-*.csv 2>/dev/null | head -1)
if [ -z "$LATEST" ]; then
  bad "no probe CSV found"
else
  AGE=$(( $(date +%s) - $(stat -c %Y "$LATEST") ))
  if [ "$AGE" -lt 120 ]; then
    ok "latest CSV written ${AGE}s ago"
  elif [ "$AGE" -lt 600 ]; then
    warn "latest CSV ${AGE}s old (check cadence)"
  else
    bad "latest CSV STALE (${AGE}s) — collection has stopped"
  fi
  ROWS=$(( $(wc -l < "$LATEST") - 1 ))
  ok "rows today: $ROWS"
fi

echo "== 4. target reachability =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 "http://${TARGET}/health" 2>/dev/null)
if [ "$CODE" = "200" ]; then
  ok "target /health = 200"
else
  bad "target /health = ${CODE:-000}"
fi

echo "== 5. frozen attack suite =="
SCRIPT="$HOME/attack/bin/attack-iot.sh"
if [ -f "$SCRIPT" ]; then
  GOT=$(sha256sum "$SCRIPT" | cut -d' ' -f1)
  if [ "$GOT" = "$FROZEN_SHA" ]; then
    ok "attack-iot.sh hash matches frozen value"
  else
    bad "attack-iot.sh CHANGED (got $GOT) — runs are no longer comparable"
  fi
else
  bad "attack-iot.sh missing"
fi

echo "== 6. attack tooling =="
for t in nmap hydra curl; do
  if command -v "$t" >/dev/null 2>&1; then
    ok "$t present"
  else
    bad "$t MISSING"
  fi
done

echo "== 7. no sleep (a suspended host fabricates target downtime) =="
for u in sleep.target suspend.target hibernate.target hybrid-sleep.target; do
  STATE=$(systemctl is-enabled "$u" 2>/dev/null)
  [ "$STATE" = "masked" ] || bad "$u is $STATE, expected masked"
done
[ "$FAILED" -eq 0 ] && ok "all sleep targets masked"

echo "== 8. disk headroom =="
USE=$(df --output=pcent / | tail -1 | tr -dc '0-9')
if [ "$USE" -lt 85 ]; then
  ok "root fs ${USE}% used"
else
  bad "root fs ${USE}% used"
fi

echo "== 8b. kernel pinned (an upgrade mid-experiment changes the instrument) =="
if grep -q "^IgnorePkg.*linux-cachyos" /etc/pacman.conf 2>/dev/null; then
  ok "kernel packages pinned in pacman.conf"
else
  bad "kernel NOT pinned — a system upgrade could change the kernel mid-run"
fi
if pacman -Syu --print-format '%n' 2>/dev/null | grep -qE "^linux-cachyos|^linux-firmware"; then
  bad "an upgrade transaction would still move kernel/firmware"
else
  ok "no kernel/firmware in a pending upgrade transaction"
fi
if [ -f /var/run/reboot-required ]; then
  warn "reboot pending"
fi

echo "== 8c. smartd disk monitoring =="
if systemctl is-active --quiet smartd; then
  ok "smartd active"
else
  warn "smartd not running — disk wear invisible"
fi

echo "== 9. backup freshness =="
MARK="$HOME/observer/data/.last-pull"
if [ -f "$MARK" ]; then
  AGE=$(( $(date +%s) - $(stat -c %Y "$MARK") ))
  if [ "$AGE" -lt 7200 ]; then
    ok "off-host backup ${AGE}s ago"
  else
    warn "off-host backup ${AGE}s old (>2h)"
  fi
else
  warn "no backup marker yet — run pull.sh"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "RESULT: PASS  (warnings: $WARNED)"
  exit 0
else
  echo "RESULT: FAIL  (failures: $FAILED, warnings: $WARNED)"
  exit 1
fi
