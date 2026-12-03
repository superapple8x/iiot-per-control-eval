#!/usr/bin/env bash
# Restore the target to a known-good database and report the timed interval.
# Usage: iot-recover.sh /var/backups/iot-device/bagian-c/known-good-<stamp>.db
# Runs as root on the Pi. Prints one machine-readable line for the run log.
set -euo pipefail

BACKUP=${1:?usage: iot-recover.sh <backup.db>}
DB=${DB_PATH:-/var/lib/iot-device/iot.db}
URL=${HEALTH_URL:-http://192.168.100.236:8080/health}

[[ -f $BACKUP ]] || { echo "no such backup: $BACKUP" >&2; exit 1; }
sqlite3 "$BACKUP" 'pragma integrity_check' | grep -qx ok || {
  echo "backup failed integrity check: $BACKUP" >&2; exit 1; }

t0=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
systemctl stop iot-device
install -o iotdev -g iotdev -m 0640 "$BACKUP" "$DB"
rm -f "$DB-wal" "$DB-shm"
systemctl start iot-device

ok=no
for _ in $(seq 1 60); do
  if curl -fsS --max-time 2 "$URL" >/dev/null 2>&1; then ok=yes; break; fi
  sleep 0.5
done
t1=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
events=$(sqlite3 "$DB" 'select count(*) from events')
# The restore rewinds the events sequence; restart the detector so it reloads
# its position from the restored sequence instead of a stale, higher one.
systemctl restart iot-detector
for _ in $(seq 1 20); do
  systemctl is-active --quiet iot-detector && break
  sleep 0.2
done

python3 - "$t0" "$t1" "$ok" "$events" "$BACKUP" <<'PY'
import datetime as dt, sys
a = dt.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
b = dt.datetime.fromisoformat(sys.argv[2].replace("Z", "+00:00"))
print(f"recovery_start={sys.argv[1]} recovery_complete={sys.argv[2]} "
      f"seconds={(b-a).total_seconds():.2f} healthy={sys.argv[3]} "
      f"events={sys.argv[4]} backup={sys.argv[5]}")
PY
[[ $ok == yes ]]
