#!/bin/bash
# Install the AEGIS push agent on a monitored node.
#
#   sudo ./deploy_agent.sh --node-id <id> --central <url> [--origin-ip <ip>]
#
# The ingest key is read from $F2B_INGEST_KEY or prompted for, never passed as
# a command-line argument (argv leaks into shell history and the process list).
set -euo pipefail

NODE=""; CENTRAL=""; ORIGIN_IP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --node-id)   NODE="$2"; shift 2 ;;
    --central)   CENTRAL="$2"; shift 2 ;;
    --origin-ip) ORIGIN_IP="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$NODE" ] && [ -n "$CENTRAL" ] || {
  echo "usage: $0 --node-id <id> --central <url> [--origin-ip <ip>]" >&2; exit 2; }

if [ -z "${F2B_INGEST_KEY:-}" ]; then
  read -r -s -p "ingest key for node '$NODE': " F2B_INGEST_KEY; echo
fi
[ -n "$F2B_INGEST_KEY" ] || { echo "no ingest key given" >&2; exit 2; }

install -d -m 755 /opt/aegis-agent
install -d -m 700 /var/lib/aegis-agent

SRC="$(cd "$(dirname "$0")/.." && pwd)/agent.py"
install -o root -g root -m 755 "$SRC" /opt/aegis-agent/agent.py
python3 -c "import ast,sys;ast.parse(open('/opt/aegis-agent/agent.py').read())"

umask 077
cat > /opt/aegis-agent/agent.env <<EOF
F2B_CENTRAL=$CENTRAL
F2B_NODE=$NODE
F2B_INGEST_KEY=$F2B_INGEST_KEY
PYTHONUNBUFFERED=1
EOF
chmod 600 /opt/aegis-agent/agent.env
chown root:root /opt/aegis-agent/agent.env

# Optional: pin the central hostname to the origin IP so agent POSTs bypass a
# CDN/WAF in front of the dashboard. TLS still validates against the hostname.
if [ -n "$ORIGIN_IP" ]; then
  HOST="${CENTRAL#https://}"; HOST="${HOST%%/*}"; HOST="${HOST%%:*}"
  if ! grep -qE "[[:space:]]${HOST}([[:space:]]|$)" /etc/hosts; then
    printf '%s %s  # AEGIS ingest: bypass CDN\n' "$ORIGIN_IP" "$HOST" >> /etc/hosts
    echo "pinned $HOST -> $ORIGIN_IP in /etc/hosts"
  fi
fi

install -o root -g root -m 644 "$(dirname "$0")/aegis-agent.service" \
  /etc/systemd/system/aegis-agent.service
systemctl daemon-reload
systemctl enable aegis-agent
systemctl restart aegis-agent
sleep 5
systemctl is-active aegis-agent
tail -5 /var/log/aegis-agent.log 2>/dev/null || true
