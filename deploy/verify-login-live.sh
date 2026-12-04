#!/bin/bash
echo "=== 1. agent masih push? (event harus bertambah) ==="
A=$(sudo /opt/f2b-dashboard/venv/bin/python -c "
import sqlite3;c=sqlite3.connect('file:/opt/f2b-dashboard/data/f2b.db?mode=ro',uri=True)
print(c.execute('select count(*) from events').fetchone()[0])")
echo "  t0: $A event"
sleep 45
Z=$(sudo /opt/f2b-dashboard/venv/bin/python -c "
import sqlite3;c=sqlite3.connect('file:/opt/f2b-dashboard/data/f2b.db?mode=ro',uri=True)
r=c.execute('select count(*), max(ts) from events').fetchone(); print(r[0], r[1])")
C=$(echo $Z | cut -d' ' -f1)
echo "  t1: $C event  (max ts: $(echo $Z | cut -d' ' -f2-))"
echo "  DELTA: $((C-A))  ← >0 berarti agent tetap menembus login (bypass API key)"

echo
echo "=== 2. jalur login: password salah harus 401 ==="
for i in 1 2 3; do
  code=$(curl -s -o /tmp/lr -w '%{http_code}' -X POST https://f2b.vandiza.com/api/auth/login \
    -H 'Content-Type: application/json' -d '{"username":"admin","password":"pasti-salah-x"}')
  printf "  attempt %s -> %s %s\n" "$i" "$code" "$(head -c 60 /tmp/lr)"
done
rm -f /tmp/lr

echo
echo "=== 3. brute-force lockout aktif? (attempt ke-6+ harus 429) ==="
for i in 4 5 6 7; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST https://f2b.vandiza.com/api/auth/login \
    -H 'Content-Type: application/json' -d '{"username":"admin","password":"salah-lagi"}')
  printf "  attempt %s -> %s\n" "$i" "$code"
done

echo
echo "=== 4. client_ip terlihat dari luar (bucket key benar?) ==="
curl -s https://f2b.vandiza.com/api/auth/me | python3 -c "import json,sys;d=json.load(sys.stdin);print('  client_ip:',d.get('client_ip'),' auth_enabled:',d.get('auth_enabled'))"
