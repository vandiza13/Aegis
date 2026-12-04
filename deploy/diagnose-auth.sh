#!/bin/bash
# Diagnose why auth_enabled is still false. Prints COUNTS and flags only,
# never the hash or the session secret.
E=/opt/f2b-dashboard/f2b.env

echo "=== 1. baris auth ada di env file? (hanya jumlah) ==="
for k in F2B_AUTH_USER F2B_AUTH_PASSWORD_HASH F2B_SESSION_SECRET; do
  printf "  %-26s %s baris\n" "$k" "$(grep -c "^$k=" $E 2>/dev/null || echo 0)"
done
echo -n "  format hash benar? "
sudo grep -q "^F2B_AUTH_PASSWORD_HASH=pbkdf2_sha256\$[0-9]\+\$[a-f0-9]\+\$[a-f0-9]\+$" $E && echo "ya (pbkdf2_sha256\$iter\$salt\$hex)" || echo "TIDAK / tidak terbaca"
echo -n "  panjang baris hash: "; sudo awk -F= '/^F2B_AUTH_PASSWORD_HASH=/{print length($2)}' $E
echo -n "  permission env    : "; sudo stat -c '%a %U:%G' $E

echo
echo "=== 2. systemd benar-benar memuat file itu? ==="
systemctl show f2b-dashboard -p EnvironmentFiles --no-pager | sed 's/^/  /'

echo
echo "=== 3. environment proses yang SEDANG jalan (hanya nama var) ==="
PID=$(systemctl show f2b-dashboard -p MainPID --value)
echo "  MainPID: $PID"
sudo tr '\0' '\n' < /proc/$PID/environ 2>/dev/null | grep -oE '^F2B_[A-Z_]+' | sort | sed 's/^/    /'
echo -n "  jumlah var F2B_AUTH* di proses: "
sudo tr '\0' '\n' < /proc/$PID/environ 2>/dev/null | grep -cE '^F2B_AUTH|^F2B_SESSION'

echo
echo "=== 4. apa kata aplikasi ==="
curl -s http://127.0.0.1:8000/api/auth/me | python3 -c "import json,sys;d=json.load(sys.stdin);print('  auth_enabled:',d.get('auth_enabled'),' authenticated:',d.get('authenticated'),' client_ip:',d.get('client_ip'))"
echo -n "  GET / status: "; curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8000/

echo
echo "=== 5. log service (apakah ada error parsing env) ==="
journalctl -u f2b-dashboard --since "-15min" --no-pager 2>/dev/null | grep -iE "environment|ignoring|invalid|parse" | tail -5 | sed 's/^/  /' || echo "  (tidak ada keluhan parsing)"
