#!/usr/bin/env python3
"""f2b_export — Threat Intelligence IOC Exports & Headless Firewall Blocklists.

Endpoints:
  GET /api/export/iocs.csv       CSV IOC report (formula-injection safe)
  GET /api/export/iocs.json      Structured JSON IOC bundle
  GET /api/export/blocklist.txt  Firewall blocklist (plain | nginx | mikrotik | nft)

Headless firewall devices (MikroTik / pfSense / OPNsense / NGINX cron) can poll
/api/export/* when login auth is enabled by setting F2B_FEED_TOKEN and sending
`Authorization: Bearer <token>` or `?token=<token>`.
"""
import csv
import hmac
import io
import ipaddress
import os
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse, Response

import f2b_core
from f2b_core import db, no_rollup

router = APIRouter()
NR = no_rollup()
_VALID_FORMATS = {"plain", "nginx", "mikrotik", "nft"}


def feed_token_valid(request) -> bool:
    """Constant-time check for optional F2B_FEED_TOKEN on /api/export/* routes."""
    expected = os.environ.get("F2B_FEED_TOKEN", "").strip()
    if not expected:
        return False
    auth = request.headers.get("authorization", "")
    supplied = ""
    if auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    elif request.query_params.get("token"):
        supplied = request.query_params.get("token", "").strip()
    if not supplied:
        return False
    return hmac.compare_digest(supplied, expected)


def _clamp_hours(hours: int) -> int:
    return max(1, min(int(hours), 8760))


def _csv_safe(v) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)."""
    s = "" if v is None else str(v)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _query_iocs(hours: int, node: str = None, active_only: bool = False,
                min_bans: int = 1, limit: int = 5000) -> list:
    hours = _clamp_hours(hours)
    min_bans = max(1, min(int(min_bans), 10000))
    lim = max(1, min(int(limit), 10000))
    since = int((datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp())

    if node and node not in ("all", "*"):
        nf, nargs = " AND node=?", [node]
    else:
        nf, nargs = "", []

    with db() as c:
        banned_rows = c.execute(
            "SELECT ip, MIN(since) since, GROUP_CONCAT(DISTINCT node) nodes"
            " FROM banned WHERE 1=1" + nf + " GROUP BY ip", nargs).fetchall()
        active_map = {r["ip"]: dict(r) for r in banned_rows}

        rows = c.execute(
            "SELECT ip, COUNT(*) bans, MIN(epoch) first_seen, MAX(epoch) last_seen,"
            " MAX(cc) cc, MAX(country) country, MAX(city) city,"
            " MAX(asn) asn, MAX(org) org,"
            " GROUP_CONCAT(DISTINCT node) nodes,"
            " GROUP_CONCAT(DISTINCT jail) jails"
            " FROM events WHERE action='Ban' AND epoch>=?" + NR + nf +
            " GROUP BY ip HAVING bans>=? ORDER BY bans DESC, last_seen DESC LIMIT ?",
            [since] + nargs + [min_bans, lim]).fetchall()

        geos = {r["ip"]: dict(r) for r in c.execute(
            "SELECT ip, cc, country, city, asn, org FROM geo").fetchall()}

    by_ip = {}
    for r in rows:
        ip = r["ip"]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        is_act = ip in active_map
        if active_only and not is_act:
            continue
        g = geos.get(ip, {})
        by_ip[ip] = {
            "ip": ip,
            "active": is_act,
            "bans": r["bans"],
            "first_seen": datetime.fromtimestamp(r["first_seen"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if r["first_seen"] else "",
            "last_seen": datetime.fromtimestamp(r["last_seen"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if r["last_seen"] else "",
            "cc": r["cc"] or g.get("cc") or "",
            "country": r["country"] or g.get("country") or "",
            "city": r["city"] or g.get("city") or "",
            "asn": r["asn"] if r["asn"] is not None else g.get("asn"),
            "org": r["org"] or g.get("org") or "",
            "nodes": sorted(x for x in (r["nodes"] or "").split(",") if x),
            "jails": sorted(x for x in (r["jails"] or "").split(",") if x),
        }

    # Include currently-banned IPs whose original Ban event predates the window
    if active_only and min_bans <= 1:
        for ip, binfo in active_map.items():
            if ip in by_ip:
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            g = geos.get(ip, {})
            by_ip[ip] = {
                "ip": ip,
                "active": True,
                "bans": 1,
                "first_seen": binfo.get("since") or "",
                "last_seen": binfo.get("since") or "",
                "cc": g.get("cc") or "",
                "country": g.get("country") or "",
                "city": g.get("city") or "",
                "asn": g.get("asn"),
                "org": g.get("org") or "",
                "nodes": sorted(x for x in (binfo.get("nodes") or "").split(",") if x),
                "jails": [],
            }
            if len(by_ip) >= lim:
                break

    return list(by_ip.values())


@router.get("/api/export/iocs.csv")
def export_iocs_csv(hours: int = 24, node: str = None,
                    active_only: int = 0, min_bans: int = 1):
    hours = _clamp_hours(hours)
    rows = _query_iocs(hours, node=node, active_only=bool(active_only), min_bans=min_bans)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ip", "active", "bans", "first_seen_utc", "last_seen_utc",
                "cc", "country", "city", "asn", "org", "nodes", "jails"])
    for r in rows:
        w.writerow([
            _csv_safe(r["ip"]),
            "true" if r["active"] else "false",
            r["bans"],
            _csv_safe(r["first_seen"]),
            _csv_safe(r["last_seen"]),
            _csv_safe(r["cc"]),
            _csv_safe(r["country"]),
            _csv_safe(r["city"]),
            f"AS{r['asn']}" if r["asn"] is not None else "",
            _csv_safe(r["org"]),
            _csv_safe(";".join(r["nodes"])),
            _csv_safe(";".join(r["jails"])),
        ])
    fname = f"aegis-iocs-{'active' if active_only else f'{hours}h'}.csv"
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/api/export/iocs.json")
def export_iocs_json(hours: int = 24, node: str = None,
                     active_only: int = 0, min_bans: int = 1, download: int = 0):
    hours = _clamp_hours(hours)
    rows = _query_iocs(hours, node=node, active_only=bool(active_only), min_bans=min_bans)
    payload = {
        "source": "AEGIS Threat Intelligence",
        "host": f2b_core.HOST_LABEL,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "window_hours": hours,
        "node": node or "all",
        "active_only": bool(active_only),
        "count": len(rows),
        "iocs": rows,
    }
    hdrs = {"Cache-Control": "no-store"}
    if download:
        fname = f"aegis-iocs-{'active' if active_only else f'{hours}h'}.json"
        hdrs["Content-Disposition"] = f'attachment; filename="{fname}"'
    return JSONResponse(content=payload, headers=hdrs)


@router.get("/api/export/blocklist.txt")
def export_blocklist(hours: int = 24, node: str = None,
                     active_only: int = 1, min_bans: int = 1,
                     format: str = "plain"):
    fmt = (format or "plain").strip().lower()
    if fmt not in _VALID_FORMATS:
        raise HTTPException(status_code=400, detail=f"invalid format (use: {', '.join(sorted(_VALID_FORMATS))})")
    hours = _clamp_hours(hours)
    rows = _query_iocs(hours, node=node, active_only=bool(active_only), min_bans=min_bans)
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")

    lines = [
        f"# AEGIS Blocklist ({fmt}) — {f2b_core.HOST_LABEL}",
        f"# Generated: {now_iso} | Scope: {node or 'all'} | Window: {hours}h | Active only: {bool(active_only)} | Count: {len(rows)}",
    ]
    for r in rows:
        try:
            addr = ipaddress.ip_address(r["ip"])
        except ValueError:
            continue
        ip_s = str(addr)
        if fmt == "plain":
            lines.append(ip_s)
        elif fmt == "nginx":
            lines.append(f"deny {ip_s};")
        elif fmt == "mikrotik":
            cmd = "/ipv6" if addr.version == 6 else "/ip"
            lines.append(f'{cmd} firewall address-list add list=aegis-block address={ip_s} comment="AEGIS"')
        elif fmt == "nft":
            set_name = "aegis_block6" if addr.version == 6 else "aegis_block"
            lines.append(f"add element inet filter {set_name} {{ {ip_s} }}")

    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )
