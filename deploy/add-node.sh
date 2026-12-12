#!/bin/bash
# Add a monitored host to AEGIS from the central side.
#
#   sudo ./add-node.sh --node-id sultannet-jkt --ip 103.x.x.x [--label "Sultan Net JKT"] [--dry-run]
#
# What it does, in order:
#   1. validates the node id against the same regex the API enforces
#   2. generates a fresh 32-hex ingest key (never reused, never on argv)
#   3. appends `node:key` to F2B_INGEST_KEYS and `node:ip` to F2B_NODE_IPS
#   4. restarts the dashboard and proves the key works (wrong key -> 401)
#   5. prints a ready-to-paste install block for the new host
#
# The key is printed ONCE. It is written with umask 077 and 0600 root.
set -euo pipefail

ENV_FILE="/opt/f2b-dashboard/f2b.env"
SERVICE="f2b-dashboard"
NODE=""; IP=""; LABEL=""; DRY=0

while [ $# -gt 0 ]; do
  case "$1" in
    --node-id) NODE="$2"; shift 2 ;;
    --ip)      IP="$2";   shift 2 ;;
    --label)   LABEL="$2"; shift 2 ;;
    --env)     ENV_FILE="$2"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

[ -n "$NODE" ] && [ -n "$IP" ] || {
  echo "usage: $0 --node-id <id> --ip <public-ip> [--label <text>] [--dry-run]" >&2; exit 2; }

# --- validate exactly like the API does -------------------------------------
python3 - "$NODE" "$IP" <<'PY'
import ipaddress, re, sys
node, ip = sys.argv[1], sys.argv[2]
if not re.match(r"^[A-Za-z0-9_.@:-]{1,64}$", node):
    sys.exit(f"invalid node id {node!r}: allowed A-Za-z0-9_.@:- (max 64)")
try:
    ipaddress.ip_address(ip)
except ValueError:
    sys.exit(f"invalid ip {ip!r}")
PY

[ -f "$ENV_FILE" ] || { echo "env file not found: $ENV_FILE" >&2; exit 2; }

if grep -qE "^F2B_INGEST_KEYS=.*(^|,|:)$NODE:" "$ENV_FILE"; then
  echo "node '$NODE' already has an ingest key; remove it first if you want to rotate" >&2
  exit 3
fi

KEY="$(openssl rand -hex 16 2>/dev/null || python3 -c 'import secrets;print(secrets.token_hex(16))')"

if [ "$DRY" = "1" ]; then
  echo "  dry-run: would add node=$NODE ip=$IP to $ENV_FILE"
  echo "  dry-run: key generated but not written (length ${#KEY})"
  exit 0
fi

BAK="${ENV_FILE}.bak-$(date +%Y%m%d-%H%M%S)"
cp -a "$ENV_FILE" "$BAK"
echo "  backup : $BAK"

# --- edit env atomically, preserving 0600 root ------------------------------
python3 - "$ENV_FILE" "$NODE" "$KEY" "$IP" <<'PY'
import os, sys, tempfile
path, node, key, ip = sys.argv[1:5]
lines = open(path).read().splitlines()

def upsert(var, addition):
    for i, line in enumerate(lines):
        if line.startswith(var + "="):
            val = line.split("=", 1)[1].strip().strip('"')
            parts = [p for p in val.split(",") if p.strip()]
            if addition in parts:
                return
            parts.append(addition)
            lines[i] = f"{var}={','.join(parts)}"
            return
    lines.append(f"{var}={addition}")

upsert("F2B_INGEST_KEYS", f"{node}:{key}")
upsert("F2B_NODE_IPS", f"{node}:{ip}")

fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
with os.fdopen(fd, "w") as fh:
    fh.write("\n".join(lines) + "\n")
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PY
chown root:root "$ENV_FILE"
echo "  env    : F2B_INGEST_KEYS + F2B_NODE_IPS diperbarui (0600 root)"

systemctl restart "$SERVICE"
sleep 8
echo -n "  service: "; systemctl is-active "$SERVICE"

# --- prove the key is enforced ---------------------------------------------
BASE="http://127.0.0.1:8000"
code_bad=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/ingest/status" \
  -H "X-API-Key: definitely-not-the-key" -H "X-F2B-Node: $NODE" \
  -H 'Content-Type: application/json' -d '{}')
code_ok=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/api/ingest/status" \
  -H "X-API-Key: $KEY" -H "X-F2B-Node: $NODE" \
  -H 'Content-Type: application/json' -d "{\"node\":\"$NODE\",\"host\":\"${LABEL:-$NODE}\",\"agent\":\"probe\",\"jail_list\":[]}")
echo "  key salah -> $code_bad (harus 401)   key baru -> $code_ok (harus 200)"
[ "$code_bad" = "401" ] && [ "$code_ok" = "200" ] || { echo "  VERIFIKASI GAGAL, periksa: journalctl -u $SERVICE -n 50" >&2; exit 4; }

cat <<EOF

  ============================================================
  NODE '$NODE' TERDAFTAR. Kunci ingest (tampil SEKALI):
  $KEY
  ============================================================

  Jalankan di host baru ($IP):

    # 1. pastikan fail2ban aktif
    systemctl is-active fail2ban || apt install -y fail2ban

    # 2. salin agent.py dari central
    scp root@<CENTRAL>:/opt/f2b-dashboard/agent.py /tmp/agent.py

    # 3. pasang
    sudo install -d -m 755 /opt/f2b-agent
    sudo install -o root -g root -m 755 /tmp/agent.py /opt/f2b-agent/agent.py
    sudo bash -c 'umask 077; cat > /opt/f2b-agent/agent.env <<ENVEOF
F2B_CENTRAL=https://f2b.vandiza.com
F2B_NODE=$NODE
F2B_INGEST_KEY=$KEY
PYTHONUNBUFFERED=1
ENVEOF'
    sudo chmod 600 /opt/f2b-agent/agent.env

    # 4. bypass Cloudflare: pin hostname ke IP origin central
    echo '<IP-ORIGIN-CENTRAL> f2b.vandiza.com  # AEGIS ingest: bypass CDN' | sudo tee -a /etc/hosts

    # 5. service
    sudo cp /tmp/f2b-agent.service /etc/systemd/system/
    sudo systemctl daemon-reload && sudo systemctl enable --now f2b-agent

  Catatan:
    - label tampilan "${LABEL:-$NODE}" sudah dipakai untuk probe tadi;
      agent asli akan menimpanya dengan hostname sebenarnya begitu terhubung.
    - sampai agent jalan, node '$NODE' tampil offline di dashboard.
EOF
