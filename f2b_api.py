#!/usr/bin/env python3
"""f2b_api — read-side API (multi-node aware)."""
import json
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Query

from f2b_core import (LOCAL_NODE, db, no_rollup, tz_offset_hours)
import f2b_core

router = APIRouter()

# recidive re-bans an IP another jail already banned: keep it out of totals
NR = no_rollup()


def _node_filter(node):
    """Return (sql_fragment, args) for an optional node filter."""
    if node and node not in ("all", "*"):
        return " AND node=?", [node]
    return "", []


def _clamp_hours(hours: int) -> int:
    return max(1, min(int(hours), 8760))


def _since(hours):
    return int((datetime.now(timezone.utc) - timedelta(hours=_clamp_hours(hours))).timestamp())


@router.get("/api/nodes")
def nodes():
    with db() as c:
        rows = c.execute("SELECT * FROM nodes ORDER BY node").fetchall()
        counts = {r["node"]: r["n"] for r in c.execute(
            "SELECT node, COUNT(*) n FROM events GROUP BY node").fetchall()}
        active = {r["node"]: r["n"] for r in c.execute(
            "SELECT node, COUNT(*) n FROM banned GROUP BY node").fetchall()}
    now = int(time.time())
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["payload"] = json.loads(d.get("payload") or "{}")
        except Exception:
            d["payload"] = {}
        age = now - (d.get("last_seen") or 0)
        d["age_s"] = age
        d["online"] = age < 180
        d["events"] = counts.get(d["node"], 0)
        d["active_bans"] = active.get(d["node"], 0)
        out.append(d)
    if LOCAL_NODE not in {o["node"] for o in out}:
        out.insert(0, {"node": LOCAL_NODE, "host": "local", "online": True,
                       "agent": "builtin", "events": counts.get(LOCAL_NODE, 0),
                       "active_bans": active.get(LOCAL_NODE, 0), "jail_list": ""})
    # resolve where each node physically sits, so the UI can draw attack arcs
    ips = f2b_core.node_ips()
    for o in out:
        nip = ips.get(o["node"], "")
        try:
            g = f2b_core.geo_lookup(nip) if nip else {}
        except Exception:
            g = {}
        o["lat"] = g.get("lat")
        o["lon"] = g.get("lon")
        o["geo_cc"] = g.get("cc")
        o["geo_country"] = g.get("country")
    return {"nodes": out, "tz_offset_h": tz_offset_hours()}


@router.get("/api/stats")
def stats(hours: int = 24, node: str = None):
    hours = _clamp_hours(hours)
    nf, nargs = _node_filter(node)
    since = _since(hours)
    with db() as c:
        def one(sql, args=None):
            return c.execute(sql, args or []).fetchone()[0]

        tot_ban = one("SELECT COUNT(*) FROM events WHERE action='Ban'" + NR + nf, nargs)
        tot_found = one("SELECT COUNT(*) FROM events WHERE action='Found'" + NR + nf, nargs)
        win_ban = one("SELECT COUNT(*) FROM events WHERE action='Ban' AND epoch>=?"
                      + NR + nf, [since] + nargs)
        uniq = one("SELECT COUNT(DISTINCT ip) FROM events WHERE action='Ban'" + NR + nf, nargs)
        cur = one("SELECT COUNT(*) FROM banned WHERE 1=1" + nf, nargs)
        cc = c.execute(
            "SELECT cc, country, COUNT(*) n FROM events WHERE action='Ban'"
            " AND epoch>=? AND cc IS NOT NULL" + NR + nf +
            " GROUP BY cc ORDER BY n DESC LIMIT 12", [since] + nargs).fetchall()
        asns = c.execute(
            "SELECT asn, MAX(org) org, COUNT(*) n, COUNT(DISTINCT ip) ips"
            " FROM events WHERE action='Ban' AND epoch>=? AND asn IS NOT NULL"
            + NR + nf + " GROUP BY asn ORDER BY n DESC LIMIT 12",
            [since] + nargs).fetchall()
        jails = c.execute(
            "SELECT node, jail, group_name, COUNT(*) n FROM events"
            " WHERE action='Ban' AND epoch>=?" + nf +
            " GROUP BY node, jail ORDER BY n DESC", [since] + nargs).fetchall()
        per_node = c.execute(
            "SELECT node, COUNT(*) n, COUNT(DISTINCT ip) u FROM events"
            " WHERE action='Ban' AND epoch>=?" + NR + nf + " GROUP BY node",
            [since] + nargs).fetchall()
        shown = c.execute(
            "SELECT node, jail, action, ip, ts, epoch FROM events"
            " WHERE action='Ban' AND epoch>=?" + nf +
            " ORDER BY epoch DESC LIMIT 6", [since] + nargs).fetchall()
    try:
        nrows = {r["node"]: dict(r) for r in db().execute(
            "SELECT node, host, last_seen, payload FROM nodes").fetchall()}
    except Exception:
        nrows = {}
    live = {}
    for nd, r in nrows.items():
        try:
            live[nd] = json.loads(r.get("payload") or "{}").get("jails", [])
        except Exception:
            live[nd] = []
    return {
        "host": f2b_core.HOST_LABEL, "local_node": LOCAL_NODE,
        "total_ban": tot_ban, "total_found": tot_found,
        "ban_window": win_ban, "unique_ips": uniq,
        "currently_banned": cur, "window_hours": hours, "node": node or "all",
        "top_countries": [{"cc": r["cc"], "country": r["country"], "count": r["n"]}
                          for r in cc],
        "top_asns": [{"asn": r["asn"], "org": r["org"] or f"AS{r['asn']}",
                      "count": r["n"], "ips": r["ips"]} for r in asns],
        "jails": [{"node": r["node"], "jail": r["jail"],
                   "group": r["group_name"], "count": r["n"]} for r in jails],
        "per_node": [{"node": r["node"], "bans": r["n"], "unique": r["u"]}
                     for r in per_node],
        "latest": [dict(r) for r in shown],
        "f2b_live": live,
        "tz_offset_h": tz_offset_hours(),
        "geo_ok": f2b_core.geo_ok(),
        "asn_ok": f2b_core.asn_ok(),
        "db": f2b_core.db_stats(),
        "uptime_s": max(0, int(time.time()) - f2b_core.STARTED_AT),
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


@router.get("/api/feed")
def feed(limit: int = 150, action: str = None, node: str = None, ip: str = None):
    nf, nargs = _node_filter(node)
    q = "SELECT * FROM events WHERE 1=1"
    args = []
    if action:
        q += " AND action=?"
        args.append(action)
    else:
        q += " AND action IN ('Ban','Unban')"
    if ip:
        q += " AND ip=?"
        args.append(ip)
    q += nf + " ORDER BY id DESC LIMIT ?"
    args += nargs + [max(1, min(limit, 1000))]
    with db() as c:
        rows = c.execute(q, args).fetchall()
    return {"events": [dict(r) for r in reversed(rows)], "node": node or "all"}


@router.get("/api/map")
def mapdata(hours: int = 24, node: str = None):
    hours = _clamp_hours(hours)
    nf, nargs = _node_filter(node)
    with db() as c:
        rows = c.execute(
            "SELECT ip, node, MIN(epoch) first_seen, MAX(epoch) last_seen,"
            " COUNT(*) hits, country, cc, city, lat, lon, asn, org, group_name,"
            " GROUP_CONCAT(DISTINCT jail) jails,"
            " GROUP_CONCAT(DISTINCT node) nodes"
            " FROM events WHERE action='Ban' AND epoch>=?"
            " AND lat IS NOT NULL" + NR + nf + " GROUP BY ip ORDER BY last_seen DESC"
            " LIMIT 2000", [_since(hours)] + nargs).fetchall()
        active = {r["ip"] for r in c.execute(
            "SELECT ip FROM banned WHERE 1=1" + nf, nargs).fetchall()}
    out = []
    for r in rows:
        d = dict(r)
        d["active"] = d["ip"] in active
        d["jails"] = sorted(x for x in (d.get("jails") or "").split(",") if x)
        d["nodes"] = sorted(x for x in (d.get("nodes") or "").split(",") if x)
        out.append(d)
    return {"points": out, "window_hours": hours}


@router.get("/api/map/timeline")
def map_timeline(hours: int = 24, node: str = None, limit: int = 600):
    """Chronological geo-located ban stream for the map attack time-scrubber."""
    hours = _clamp_hours(hours)
    lim = max(1, min(int(limit), 1000))
    nf, nargs = _node_filter(node)
    since = _since(hours)
    with db() as c:
        rows = c.execute(
            "SELECT epoch, ip, lat, lon, node, group_name, cc, country"
            " FROM events WHERE action='Ban' AND epoch>=?"
            " AND lat IS NOT NULL" + NR + nf +
            " ORDER BY epoch DESC LIMIT ?",
            [since] + nargs + [lim]).fetchall()
    ev = [
        {"e": r["epoch"], "ip": r["ip"], "lat": r["lat"], "lon": r["lon"],
         "n": r["node"], "g": r["group_name"] or "auth", "cc": r["cc"], "c": r["country"]}
        for r in reversed(rows)
    ]
    return {
        "events": ev,
        "min_epoch": ev[0]["e"] if ev else since,
        "max_epoch": ev[-1]["e"] if ev else int(time.time()),
        "window_hours": hours,
    }


@router.get("/api/top-ips")
def topips(limit: int = 15, hours: int = 720, node: str = None):
    hours = _clamp_hours(hours)
    nf, nargs = _node_filter(node)
    with db() as c:
        found = c.execute(
            "SELECT ip, MAX(node) node, COUNT(*) n FROM events WHERE epoch>=?" + NR + nf +
            " GROUP BY ip ORDER BY n DESC LIMIT ?",
            [_since(hours)] + nargs + [max(1, min(limit, 100))]).fetchall()
        banned = {r["ip"]: r["epoch"] for r in c.execute(
            "SELECT ip,epoch FROM banned WHERE 1=1" + nf, nargs).fetchall()}
        geos = {r["ip"]: dict(r) for r in c.execute(
            "SELECT ip,country,cc,city,lat,lon,asn,org FROM geo").fetchall()}
    return {"ips": [{**dict(r), "geo": geos.get(r["ip"], {}),
                     "banned": r["ip"] in banned} for r in found],
            "window_hours": hours}


@router.get("/api/history")
def history(hours: int = 24, bucket_min: int = 15, node: str = None):
    hours = _clamp_hours(hours)
    bucket_min = max(1, min(bucket_min, 1440))
    nf, nargs = _node_filter(node)
    since = _since(hours)
    with db() as c:
        rows = c.execute(
            "SELECT epoch, action FROM events WHERE epoch>=?"
            " AND action IN ('Ban','Found')" + NR + nf, [since] + nargs).fetchall()
    # Cap total buckets at ~500 so extreme (hours, bucket_min) params cannot OOM.
    min_size = max(60, (hours * 3600) // 500)
    size = max(bucket_min * 60, min_size)
    eff_bucket_min = max(1, size // 60)
    start = since - (since % size)
    n = max(0, (int(time.time()) - start) // size)
    buckets = {start + i * size: {"Ban": 0, "Found": 0} for i in range(n + 1)}
    for r in rows:
        k = start + ((r["epoch"] - start) // size) * size
        if k in buckets:
            buckets[k][r["action"]] += 1
    off_s = tz_offset_hours() * 3600
    return {"bucket_min": eff_bucket_min, "series": [
        {"t": datetime.fromtimestamp(k + off_s, tz=timezone.utc).strftime("%Y-%m-%d %H:%M"),
         **v} for k, v in sorted(buckets.items())]}


@router.get("/api/banned")
def banned(node: str = None):
    if node and node not in ("all", "*"):
        nf, nargs = " AND b.node=?", [node]
    else:
        nf, nargs = "", []
    with db() as c:
        rows = c.execute(
            "SELECT b.ip, b.node, b.since, g.country, g.cc, g.city, g.lat, g.lon, g.asn, g.org"
            " FROM banned b LEFT JOIN geo g ON g.ip=b.ip WHERE 1=1" + nf +
            " ORDER BY b.epoch DESC", nargs).fetchall()
    return {"banned": [dict(r) for r in rows]}


@router.get("/api/health")
def health():
    return {"ok": True, "host": f2b_core.HOST_LABEL, "node": LOCAL_NODE,
            "engine": f2b_core.ENGINE, "tz_offset_h": tz_offset_hours(),
            "uptime_s": max(0, int(time.time()) - f2b_core.STARTED_AT),
            **f2b_core.db_stats(),
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
