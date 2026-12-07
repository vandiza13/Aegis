#!/usr/bin/env python3
"""f2b_insights — analytics layer: attacker profiling, posture score, heatmap, trend."""
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter

from f2b_core import db, no_rollup, tz_offset_hours

router = APIRouter()

# recidive re-bans an IP another jail already banned: keep it out of totals
NR = no_rollup()
ROLLUP_SQL = no_rollup()[len(" AND "):]


def _clamp_hours(hours: int) -> int:
    return max(1, min(int(hours), 8760))


def _since(hours):
    return int((datetime.now(timezone.utc) - timedelta(hours=_clamp_hours(hours))).timestamp())


def _nf(node):
    if node and node not in ("all", "*"):
        return " AND node=?", [node]
    return "", []


@router.get("/api/attackers")
def attackers(limit: int = 12, hours: int = 720, node: str = None):
    """Full offender profile: persistence, node spread, jail spread, escalation."""
    hours = _clamp_hours(hours)
    nf, nargs = _nf(node)
    since = _since(hours)
    lim = min(max(limit, 1), 100)
    with db() as c:
        rows = c.execute(
            "SELECT ip, COUNT(*) hits,"
            " SUM(action='Ban' AND " + ROLLUP_SQL + ") bans,"
            " SUM(action='Unban') unbans,"
            " MIN(epoch) first_seen, MAX(epoch) last_seen,"
            " COUNT(DISTINCT node) node_spread,"
            " COUNT(DISTINCT jail) jail_spread,"
            " COUNT(DISTINCT substr(ts,1,10)) active_days"
            " FROM events WHERE epoch>=?" + nf +
            " GROUP BY ip ORDER BY bans DESC, hits DESC LIMIT ?",
            [since] + nargs + [lim]).fetchall()
        geos = {r["ip"]: dict(r) for r in c.execute(
            "SELECT ip,country,cc,city,lat,lon,asn,org FROM geo").fetchall()}
        banned = {r["ip"] for r in c.execute(
            "SELECT ip FROM banned WHERE 1=1" + nf, nargs).fetchall()}
        jails = {}
        nodes = {}
        for r in c.execute(
                "SELECT ip, jail, node FROM events WHERE action='Ban' AND epoch>=?"
                + nf + " GROUP BY ip, jail, node", [since] + nargs).fetchall():
            jails.setdefault(r["ip"], set()).add(r["jail"])
            nodes.setdefault(r["ip"], set()).add(r["node"])
    out = []
    now = int(time.time())
    for r in rows:
        d = dict(r)
        d["geo"] = geos.get(d["ip"], {})
        d["active"] = d["ip"] in banned
        d["jails"] = sorted(jails.get(d["ip"], []))
        d["nodes"] = sorted(nodes.get(d["ip"], []))
        d["span_h"] = round((d["last_seen"] - d["first_seen"]) / 3600.0, 1)
        d["age_h"] = round((now - d["last_seen"]) / 3600.0, 1)
        # persistence score: repeat bans across days and nodes, still active
        d["threat"] = min(100, int(
            (d["bans"] or 0) * 4
            + (d["active_days"] or 0) * 8
            + (d["node_spread"] or 0) * 12
            + (d["jail_spread"] or 0) * 6
            + (15 if d["active"] else 0)))
        out.append(d)
    return {"attackers": out, "window_hours": hours,
            "tz_offset_h": tz_offset_hours()}


@router.get("/api/posture")
def posture(hours: int = 24):
    """Per-node security posture: 0-100 score + contributing factors."""
    hours = _clamp_hours(hours)
    since = _since(hours)
    prev = since - (hours * 3600)
    with db() as c:
        cur = c.execute(
            "SELECT node, COUNT(*) bans, COUNT(DISTINCT ip) uniq,"
            " SUM(action='Ban') nb FROM events WHERE epoch>=?"
            " AND action IN ('Ban','Found')" + NR + " GROUP BY node", (since,)).fetchall()
        old = {r["node"]: r["nb"] for r in c.execute(
            "SELECT node, SUM(action='Ban') nb FROM events WHERE epoch>=?"
            " AND epoch<? AND action IN ('Ban','Found')" + NR + " GROUP BY node",
            (prev, since)).fetchall()}
        active = {r["node"]: r["n"] for r in c.execute(
            "SELECT node, COUNT(*) n FROM banned GROUP BY node").fetchall()}
        last = {r["node"]: r["last_seen"] for r in c.execute(
            "SELECT node, last_seen FROM nodes").fetchall()}
    now = int(time.time())
    # A node with no events in the window must still be scored: an agent that
    # died sends nothing, and dropping it would hide the offline penalty.
    rows = {r["node"]: dict(r) for r in cur}
    for n in last:
        rows.setdefault(n, {"node": n, "bans": 0, "uniq": 0, "nb": 0})
    nodes = []
    for r in rows.values():
        nb = r["nb"] or 0
        ob = old.get(r["node"], 0) or 0
        delta = 0 if not ob else round((nb - ob) * 100.0 / ob, 1)
        online = (now - (last.get(r["node"]) or 0)) < 180
        # score: lower attack pressure + online + fresh data = better
        pressure = min(60, int((nb / max(hours, 1)) * 2))
        score = 100 - pressure - (0 if online else 35)
        score = max(0, min(100, score))
        nodes.append({
            "node": r["node"], "bans": nb, "unique": r["uniq"],
            "active_bans": active.get(r["node"], 0),
            "delta_pct": delta, "online": online, "score": score,
            "grade": "A" if score >= 85 else "B" if score >= 70 else
                     "C" if score >= 50 else "D",
        })
    nodes.sort(key=lambda x: x["score"])
    overall = int(sum(n["score"] for n in nodes) / len(nodes)) if nodes else 0
    return {"posture": nodes, "overall": overall,
            "grade": "A" if overall >= 85 else "B" if overall >= 70 else
                     "C" if overall >= 50 else "D",
            "window_hours": hours, "tz_offset_h": tz_offset_hours()}


@router.get("/api/heatmap")
def heatmap(days: int = 7, node: str = None):
    """day x hour grid of ban volume, in node-local time (WIB)."""
    nf, nargs = _nf(node)
    days = min(max(days, 1), 30)
    off = tz_offset_hours()
    since = _since(days * 24)
    with db() as c:
        rows = c.execute(
            "SELECT epoch FROM events WHERE action='Ban' AND epoch>=?" + NR + nf,
            [since] + nargs).fetchall()
    grid = {}
    for r in rows:
        d = datetime.fromtimestamp(r["epoch"] + off * 3600, tz=timezone.utc)
        key = d.strftime("%Y-%m-%d")
        grid.setdefault(key, [0] * 24)[d.hour] += 1
    keys = sorted(grid)
    cells = [[grid[k][h] for h in range(24)] for k in keys]
    peak = max([max(row) for row in cells], default=0)
    flat = [v for row in cells for v in row]
    total = sum(flat)
    top_hour = None
    if flat:
        idx = flat.index(max(flat))
        top_hour = {"day": keys[idx // 24], "hour": idx % 24, "count": max(flat)}
    return {"days": keys, "cells": cells, "peak": peak, "total": total,
            "peak_cell": top_hour, "tz_offset_h": off}


@router.get("/api/trend")
def trend(hours: int = 24, node: str = None):
    """Current window vs the one before it: country + jail + volume deltas."""
    hours = _clamp_hours(hours)
    nf, nargs = _nf(node)
    cur_s = _since(hours)
    old_s = cur_s - hours * 3600

    def pct(a, b):
        if not b:
            return None if not a else 100.0
        return round((a - b) * 100.0 / b, 1)

    with db() as c:
        def cc(s, e):
            return {r["cc"]: (r["country"], r["n"]) for r in c.execute(
                "SELECT cc, country, COUNT(*) n FROM events WHERE action='Ban'"
                " AND epoch>=? AND epoch<? AND cc IS NOT NULL" + NR + nf +
                " GROUP BY cc", [s, e] + nargs).fetchall()}
        cur_cc, old_cc = cc(cur_s, cur_s + 10 ** 9), cc(old_s, cur_s)
        cur_j = {r["jail"]: r["n"] for r in c.execute(
            "SELECT jail, COUNT(*) n FROM events WHERE action='Ban'"
            " AND epoch>=?" + nf + " GROUP BY jail", [cur_s] + nargs).fetchall()}
        old_j = {r["jail"]: r["n"] for r in c.execute(
            "SELECT jail, COUNT(*) n FROM events WHERE action='Ban'"
            " AND epoch>=? AND epoch<?" + nf + " GROUP BY jail",
            [old_s, cur_s] + nargs).fetchall()}
        cur_t = c.execute("SELECT COUNT(*) FROM events WHERE action='Ban'"
                          " AND epoch>=?" + NR + nf, [cur_s] + nargs).fetchone()[0]
        old_t = c.execute("SELECT COUNT(*) FROM events WHERE action='Ban'"
                          " AND epoch>=? AND epoch<?" + NR + nf,
                          [old_s, cur_s] + nargs).fetchone()[0]
    countries = []
    for k in set(cur_cc) | set(old_cc):
        a = cur_cc.get(k, ("", 0))[1]
        b = old_cc.get(k, ("", 0))[1]
        name = (cur_cc.get(k) or old_cc.get(k))[0]
        countries.append({"cc": k, "country": name, "now": a, "prev": b,
                          "delta_pct": pct(a, b)})
    countries.sort(key=lambda x: x["now"], reverse=True)
    jails = [{"jail": j, "now": cur_j.get(j, 0), "prev": old_j.get(j, 0),
              "delta_pct": pct(cur_j.get(j, 0), old_j.get(j, 0))}
             for j in sorted(set(cur_j) | set(old_j),
                             key=lambda x: cur_j.get(x, 0), reverse=True)]
    return {"total_now": cur_t, "total_prev": old_t,
            "total_delta_pct": pct(cur_t, old_t),
            "countries": countries[:10], "jails": jails,
            "window_hours": hours}
