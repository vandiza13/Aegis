#!/bin/bash
APP=/opt/f2b-dashboard
echo "=== 1. node & versi agent yang dilaporkan ==="
sudo $APP/venv/bin/python - <<'PY'
import sqlite3
c = sqlite3.connect("file:/opt/f2b-dashboard/data/f2b.db?mode=ro", uri=True)
cols = [r[1] for r in c.execute("pragma table_info(nodes)")]
show = [x for x in ("node","ts","agent","host","jail_list") if x in cols]
print("  kolom:", ",".join(show))
for r in c.execute(f"select {','.join(show)} from nodes order by node"):
    print("   ", dict(zip(show, r)))
PY

echo
echo "=== 2. data segar? (event 3 menit terakhir) ==="
sudo $APP/venv/bin/python - <<'PY'
import sqlite3
c = sqlite3.connect("file:/opt/f2b-dashboard/data/f2b.db?mode=ro", uri=True)
n = c.execute("select count(*) from events where ts >= datetime('now','-3 minutes')").fetchone()[0]
print("  event 3 menit terakhir:", n, "(>0 = agent menembus auth & ingest jalan)")
print("  total event:", format(c.execute("select count(*) from events").fetchone()[0], ","))
PY

echo
echo "=== 3. ASN database (fitur baru): coba pasang ==="
cd /tmp
URL="https://download.db-ip.com/free/dbip-asn-lite-$(date +%Y-%m).mmdb.gz"
echo "  coba: $URL"
if curl -sfL --max-time 90 -o asn.mmdb.gz "$URL"; then
  gunzip -f asn.mmdb.gz
  sudo install -o root -g root -m 644 asn.mmdb $APP/data/dbip-asn-lite.mmdb
  echo "  terpasang: $(sudo ls -lh $APP/data/dbip-asn-lite.mmdb | awk '{print $5}')"
  rm -f asn.mmdb
  sudo systemctl restart f2b-dashboard
  sleep 6
  echo -n "  asn_ok sekarang: "
  curl -s http://127.0.0.1:8000/api/health | python3 -c "import json,sys;print(json.load(sys.stdin).get('asn_ok'))"
else
  echo "  GAGAL ambil (fitur ASN tetap off, tidak masalah)"
fi
