#!/bin/bash
# Acceptance test for the rate limiter fix: from ONE client (this host, via
# Cloudflare) six bad logins must reach 429 — previously every attempt landed in
# a different Cloudflare-edge bucket and nobody was ever locked out.
B=https://f2b.vandiza.com
echo "=== 6 percobaan login gagal dari SATU klien (via Cloudflare) ==="
for i in $(seq 1 7); do
  code=$(curl -s -o /tmp/r -w '%{http_code}' --max-time 20 -X POST $B/api/auth/login \
    -H 'Content-Type: application/json' -d '{"username":"admin","password":"salah-terus"}')
  msg=$(head -c 70 /tmp/r | tr -d '\n')
  printf "  attempt %s -> %s  %s\n" "$i" "$code" "$msg"
  [ "$code" = "429" ] && { echo "  ✓ lockout aktif pada attempt $i"; break; }
done
rm -f /tmp/r
echo
echo "=== client_ip yang dipakai bucket ==="
curl -s --max-time 15 $B/api/auth/me | python3 -c "import json,sys;print('  ', json.load(sys.stdin).get('client_ip'))"
