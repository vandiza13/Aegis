#!/bin/bash
APP=/opt/f2b-dashboard
B=http://127.0.0.1:8000

echo "=== 1. service & versi ==="
echo -n "  service   : "; systemctl is-active f2b-dashboard
echo -n "  uptime    : "; curl -s $B/api/health | python3 -c "import json,sys;d=json.load(sys.stdin);print(d['uptime_s'],'s | node',d['node'])"

echo
echo "=== 2. migrasi DB: tabel baru ada? ==="
sudo $APP/venv/bin/python - <<'PY'
import sqlite3
c = sqlite3.connect("file:/opt/f2b-dashboard/data/f2b.db?mode=ro", uri=True)
tabs = [r[0] for r in c.execute("select name from sqlite_master where type='table' order by name")]
print("  tabel:", tabs)
print("  events:", format(c.execute("select count(*) from events").fetchone()[0], ","), "(harus tetap ~203k, tidak terprune)")
for t in ("alerts","whitelist","commands","audit_log"):
    try:
        print(f"  {t}: {c.execute(f'select count(*) from {t}').fetchone()[0]} baris")
    except Exception as e:
        print(f"  {t}: ERROR {e}")
PY

echo
echo "=== 3. endpoint baru (butuh login = 401, itu benar) ==="
for p in /api/alerts /api/audit /api/actions/config /api/whitelist /api/commands \
         /api/export/blocklist.txt /api/export/iocs.json /api/map/timeline /assets/aegis.css /assets/map.js /assets/app.js; do
  printf "  %-28s %s\n" "$p" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 $B$p)"
done

echo
echo "=== 4. lockout / login tetap jalan ==="
echo -n "  GET /        : "; curl -s -o /dev/null -w "%{http_code} (302=arah ke /login)\n" $B/
echo -n "  GET /login   : "; curl -s -o /dev/null -w "%{http_code}\n" $B/login
echo -n "  POST salah   : "; curl -s -o /dev/null -w "%{http_code} (401=benar)\n" -X POST $B/api/auth/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"salah"}'

echo
echo "=== 5. agent versi LAMA masih diterima? (kompatibilitas) ==="
curl -s $B/api/ingest/status | head -c 200; echo
echo -n "  node terakhir update: "
sudo $APP/venv/bin/python -c "
import sqlite3;c=sqlite3.connect('file:/opt/f2b-dashboard/data/f2b.db?mode=ro',uri=True)
for r in c.execute('select node,max(ts) from events group by node'): print('   ',r[0],r[1])"

echo
echo "=== 6. active response status (login aktif -> otomatis ON?) ==="
sudo grep -c "ACTIVE_RESPONSE" $APP/f2b.env | xargs echo "  F2B_ACTIVE_RESPONSE di env:"
sudo $APP/venv/bin/python -c "
import sys; sys.path.insert(0,'$APP')
import os
os.environ.setdefault('F2B_APP_DIR','$APP')
import f2b_actions
print('  active_response_enabled():', f2b_actions.active_response_enabled())
print('  dry_run_mode():', f2b_actions.dry_run_mode())"
