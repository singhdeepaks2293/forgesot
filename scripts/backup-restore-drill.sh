#!/bin/sh
# Backup/restore drill: init -> seed -> backup (VACUUM INTO) -> restore to
# new file -> check -> serve restored -> verify counts/object/token/login.
set -eu
cd "$(dirname "$0")/.."
BIN="${FORGESOT_BIN:-target/release/forgesot}"
PORT="${FORGESOT_DRILL_PORT:-18742}"
WORK="$(mktemp -d target/drill-XXXXXX)"
trap 'kill ${SRV:-} 2>/dev/null || true; rm -rf "$WORK"' EXIT
export FORGESOT_ADMIN_USER=admin FORGESOT_ADMIN_PASSWORD=drillpass12345
"$BIN" init --db "$WORK/orig.db" >/dev/null
TOKEN="$("$BIN" token create --db "$WORK/orig.db" --user breakglass-admin --name drill | awk '{print $NF}')"
"$BIN" serve --api-only --bind "127.0.0.1:$PORT" --db "$WORK/orig.db" >/dev/null 2>&1 &
SRV=$!; sleep 1
# seed a known object via API
SITE="$(curl -s -H "Authorization: Token $TOKEN" "http://127.0.0.1:$PORT/api/v1/location-types?slug=site" | python3 -c 'import json,sys;print(json.load(sys.stdin)["results"][0]["id"])')"
curl -s -X POST -H "Authorization: Token $TOKEN" -H 'content-type: application/json' \
  -d "{\"name\":\"DrillDC\",\"slug\":\"drill-dc\",\"location_type_id\":\"$SITE\"}" \
  "http://127.0.0.1:$PORT/api/v1/locations" | grep -q DrillDC
kill $SRV; wait $SRV 2>/dev/null || true
"$BIN" backup --db "$WORK/orig.db" --out "$WORK/backup.db"
cp "$WORK/backup.db" "$WORK/restored.db"   # restore = place backup file
"$BIN" check --db "$WORK/restored.db"
"$BIN" export-audit --db "$WORK/restored.db" --out "$WORK/audit.jsonl"
echo "audit entries: $(wc -l < "$WORK/audit.jsonl")"
"$BIN" serve --with-gui --bind "127.0.0.1:$PORT" --db "$WORK/restored.db" >/dev/null 2>&1 &
SRV=$!; sleep 1
# pre-backup token still works on restored DB; known object present
curl -s -H "Authorization: Token $TOKEN" "http://127.0.0.1:$PORT/api/v1/locations?q=DrillDC" | grep -q DrillDC
echo "token + known object OK on restored DB"
# break-glass admin password login still works (bootstrap `admin` -> `breakglass-admin`)
curl -s -X POST -H 'content-type: application/json' \
  -d '{"username":"breakglass-admin","password":"drillpass12345"}' \
  "http://127.0.0.1:$PORT/api/v1/auth/login" | grep -q csrf_token
echo "breakglass-admin login OK on restored DB"
curl -s "http://127.0.0.1:$PORT/healthz"; echo
kill $SRV; wait $SRV 2>/dev/null || true; SRV=
echo "BACKUP/RESTORE DRILL PASS"
