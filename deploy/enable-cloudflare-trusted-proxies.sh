#!/bin/bash
# Add Cloudflare trusted_proxies to Caddy so the real client IP survives to the
# app. Without this, Caddy's X-Forwarded-For ends with the Cloudflare edge IP and
# every login rate-limit bucket collapses onto that edge (global lockout).
#
# Caddy only honours CF-Connecting-IP / X-Forwarded-For when the peer is inside
# these ranges, so a direct hit on the origin cannot spoof them. Agents connect
# directly and are unaffected: their headers are untrusted, so Caddy uses the
# real peer address.
set -e

CF4=$(curl -s --max-time 25 https://www.cloudflare.com/ips-v4 | tr '\n' ' ')
CF6=$(curl -s --max-time 25 https://www.cloudflare.com/ips-v6 | tr '\n' ' ')
[ -n "$CF4" ] || { echo "failed to fetch Cloudflare ranges"; exit 1; }

CFG=/etc/caddy/Caddyfile
BAK=/tmp/Caddyfile.bak-$(date +%Y%m%d-%H%M%S)

if grep -qE "trusted_proxies" "$CFG"; then
  echo "trusted_proxies already present, nothing to do"
  exit 0
fi

cp -a "$CFG" "$BAK"
echo "backup: $BAK"

TMP=$(mktemp)
{
  echo "{"
  echo "	# Cloudflare is the only proxy in front of this origin. Trusting its"
  echo "	# ranges lets Caddy resolve the real client IP from CF-Connecting-IP;"
  echo "	# direct (non-CF) peers such as the fail2ban push agents are untrusted"
  echo "	# and keep using their socket address."
  echo "	servers {"
  echo "		trusted_proxies static $CF4 $CF6"
  echo "		client_ip_headers CF-Connecting-IP X-Forwarded-For"
  echo "	}"
  echo "}"
  echo ""
  cat "$CFG"
} > "$TMP"

caddy validate --config "$TMP" --adapter caddyfile >/tmp/validate.log 2>&1 && {
  install -o root -g root -m 644 "$TMP" "$CFG"
  rm -f "$TMP"
  echo "config installed"
} || {
  echo "VALIDATION FAILED — config NOT installed:"
  tail -5 /tmp/validate.log
  rm -f "$TMP"
  exit 1
}

systemctl reload caddy && echo "caddy reloaded: $(systemctl is-active caddy)"
