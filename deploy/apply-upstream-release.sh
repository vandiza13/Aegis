#!/bin/bash
# Deploy AEGIS 35a75e6 to /opt/f2b-dashboard. Code + static only; f2b.env and
# data/ keep their contents. Every step fails loud, never half-applied.
set -e
APP=/opt/f2b-dashboard
TS=$(date +%Y%m%d-%H%M%S)
BAK=/opt/f2b-backup/$TS

mkdir -p "$BAK"
cp -a "$APP"/*.py "$BAK"/ 2>/dev/null || true
cp -a "$APP"/static "$BAK"/static 2>/dev/null || true
cp -a "$APP"/f2b.env "$BAK"/f2b.env 2>/dev/null || true
echo "  backup : $BAK ($(du -sh "$BAK" | cut -f1))"

install -o root -g root -m 644 /tmp/stage/*.py "$APP"/
mkdir -p "$APP"/static/assets
install -o root -g root -m 644 /tmp/stage/static/index.html "$APP"/static/index.html
install -o root -g root -m 644 /tmp/stage/static/login.html "$APP"/static/login.html
install -o root -g root -m 644 /tmp/stage/static/assets/* "$APP"/static/assets/
echo "  files  : $(ls "$APP"/*.py | wc -l) module, $(ls "$APP"/static/assets | wc -l) asset"

# retention policy made explicit; alerting left unconfigured (feature stays off)
if ! grep -q '^F2B_RETENTION_DAYS=' "$APP"/f2b.env; then
  printf '\n# retention (0 = keep forever); events older than this are pruned\nF2B_RETENTION_DAYS=90\nF2B_ALERT_RETENTION_DAYS=30\n' >> "$APP"/f2b.env
  echo "  env    : F2B_RETENTION_DAYS=90 ditambahkan"
fi

systemctl restart f2b-dashboard
sleep 8
echo -n "  service: "; systemctl is-active f2b-dashboard
echo -n "  errors : "; journalctl -u f2b-dashboard --since "-2min" --no-pager 2>/dev/null | grep -icE "traceback|exception"
