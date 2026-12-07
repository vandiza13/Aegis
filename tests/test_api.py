#!/usr/bin/env python3
"""API regression tests: ingest validation, recidive roll-up, node scoping,
posture for silent nodes, geo status. Needs fastapi + httpx."""
import os
import sys
import tempfile
import time
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="aegis-api-")
os.environ.pop("F2B_APP_DIR", None)            # must default to the checkout
os.environ["F2B_DB"] = os.path.join(WORK, "data", "api.db")   # dir not created yet
os.environ["F2B_MMDB"] = os.path.join(WORK, "missing.mmdb")
os.environ["F2B_LOG"] = os.path.join(WORK, "missing.log")
os.environ["F2B_NODE"] = "central"
os.environ["F2B_INGEST_KEYS"] = "web-01:k1,web-02:k2,web-03:k3"
sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient  # noqa: E402

import f2b_core  # noqa: E402
from app import app  # noqa: E402


def check(label, cond, extra=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + (("  " + str(extra)) if extra else ""))
    return cond


now = int(time.time())
ts = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")


def ev(ip, jail="sshd", action="Ban", ms=0, group=None):
    e = {"ts": ts, "epoch": now, "ms": ms, "jail": jail, "action": action, "ip": ip}
    if group:
        e["group"] = group
    return e


ok = True
ok &= check("APP_DIR defaults to checkout", os.path.samefile(f2b_core.APP_DIR, ROOT),
            f2b_core.APP_DIR)

with TestClient(app) as cl:
    ok &= check("data dir auto-created", os.path.isdir(os.path.join(WORK, "data")))
    ok &= check("index served (utf-8)", cl.get("/").status_code == 200)

    # ---- auth --------------------------------------------------------------
    r = cl.post("/api/ingest", json={"events": []})
    ok &= check("no key -> 401", r.status_code == 401, r.status_code)
    r = cl.post("/api/ingest", json={"node": "web-02", "events": []},
                headers={"X-API-Key": "k1"})
    ok &= check("foreign node -> 403", r.status_code == 403, r.status_code)
    r = cl.post("/api/ingest", json={"node": 123, "events": []},
                headers={"X-API-Key": "k1"})
    ok &= check("non-string node -> 403, not 500", r.status_code == 403, r.status_code)

    # ---- validation: markup never gets stored ------------------------------
    r = cl.post("/api/ingest", headers={"X-API-Key": "k1"}, json={"node": "web-01", "events": [
        ev("1.1.1.1"),
        ev("1.1.1.1", jail="recidive", ms=5, group="recidive"),
        ev("<img src=x onerror=alert(1)>"),
        ev("3.3.3.3", jail="<script>alert(1)</script>"),
        ev("3.3.3.3", action="<b>Ban</b>"),
        ev("3.3.3.3", group="<i>x</i>"),
        {"garbage": True},
    ]})
    j = r.json()
    ok &= check("only valid events accepted", j.get("received") == 2 and j.get("inserted") == 2, j)
    with f2b_core.db() as c:
        bad = c.execute("SELECT COUNT(*) FROM events WHERE ip LIKE '%<%'"
                        " OR jail LIKE '%<%' OR group_name LIKE '%<%'").fetchone()[0]
    ok &= check("no markup stored", bad == 0, bad)

    r = cl.post("/api/ingest", headers={"X-API-Key": "k2"},
                json={"node": "web-02", "events": [ev("2.2.2.2")]})
    ok &= check("web-02 ingest", r.json().get("inserted") == 1, r.json())

    # web-02 currently bans 1.1.1.1 (seen on web-01) and 2.2.2.2
    r = cl.post("/api/ingest/status", headers={"X-API-Key": "k2"}, json={
        "node": "web-02", "host": "<b>evil</b>", "jail_list": ["sshd", "<x>"],
        "jails": [{"jail": "sshd", "present": True, "currently_banned": 2,
                   "banned_ips": ["1.1.1.1", "2.2.2.2", "<svg onload=1>"]}]})
    ok &= check("status accepted", r.status_code == 200, r.text)
    nodes = {n["node"]: n for n in cl.get("/api/nodes").json()["nodes"]}
    ok &= check("bad host replaced by node id", nodes["web-02"]["host"] == "web-02",
                nodes["web-02"]["host"])
    ok &= check("bad jail name dropped", nodes["web-02"]["jail_list"] == "sshd",
                nodes["web-02"]["jail_list"])
    banned = {b["ip"] for b in cl.get("/api/banned").json()["banned"]}
    ok &= check("bad banned ip dropped", banned == {"1.1.1.1", "2.2.2.2"}, banned)

    # ---- recidive must not double count ------------------------------------
    s = cl.get("/api/stats").json()
    ok &= check("total_ban excludes recidive", s["total_ban"] == 2, s["total_ban"])
    ok &= check("ban_window excludes recidive", s["ban_window"] == 2, s["ban_window"])
    pn = {p["node"]: p["bans"] for p in s["per_node"]}
    ok &= check("per_node excludes recidive", pn.get("web-01") == 1, pn)
    ok &= check("jail breakdown still lists recidive",
                any(x["jail"] == "recidive" for x in s["jails"]))
    ok &= check("geo_ok reflects missing mmdb", s["geo_ok"] is False, s["geo_ok"])
    a = {x["ip"]: x for x in cl.get("/api/attackers").json()["attackers"]}
    ok &= check("attacker bans exclude recidive", a["1.1.1.1"]["bans"] == 1, a["1.1.1.1"]["bans"])
    t = cl.get("/api/trend").json()
    ok &= check("trend total excludes recidive", t["total_now"] == 2, t["total_now"])
    h = cl.get("/api/heatmap").json()
    ok &= check("heatmap excludes recidive", h["total"] == 2, h["total"])

    # ---- active flag must respect the node filter --------------------------
    m_all = {p["ip"]: p["active"] for p in cl.get("/api/map").json()["points"]}
    m_w1 = {p["ip"]: p["active"] for p in cl.get("/api/map?node=web-01").json()["points"]}
    # no mmdb -> no lat/lon -> map is empty; fall back to attackers/top-ips
    a1 = {x["ip"]: x["active"] for x in
          cl.get("/api/attackers?node=web-01").json()["attackers"]}
    ok &= check("attackers: 1.1.1.1 not active on web-01", a1.get("1.1.1.1") is False, a1)
    aa = {x["ip"]: x["active"] for x in cl.get("/api/attackers").json()["attackers"]}
    ok &= check("attackers: 1.1.1.1 active fleet-wide", aa.get("1.1.1.1") is True, aa)
    ti = {x["ip"]: x["banned"] for x in cl.get("/api/top-ips?node=web-01").json()["ips"]}
    ok &= check("top-ips: 1.1.1.1 not banned on web-01", ti.get("1.1.1.1") is False, ti)
    ok &= check("map endpoints respond", isinstance(m_all, dict) and isinstance(m_w1, dict))

    # ---- posture must include silent / offline nodes -----------------------
    cl.post("/api/ingest/status", headers={"X-API-Key": "k3"},
            json={"node": "web-03", "host": "web-03", "jail_list": [], "jails": []})
    with f2b_core.db() as c:
        c.execute("UPDATE nodes SET last_seen=? WHERE node='web-03'", (now - 3600,))
    p = {n["node"]: n for n in cl.get("/api/posture").json()["posture"]}
    ok &= check("silent node listed in posture", "web-03" in p, list(p))
    if "web-03" in p:
        ok &= check("silent node penalised as offline",
                    p["web-03"]["online"] is False and p["web-03"]["score"] <= 65,
                    p["web-03"])

    # ---- query bounds & geo cache hygiene ----------------------------------
    h_big = cl.get("/api/history?hours=999999&bucket_min=1").json()
    ok &= check("history caps extreme buckets safely",
                1 <= len(h_big.get("series", [])) <= 505, len(h_big.get("series", [])))
    f_neg = cl.get("/api/feed?limit=-1").json()
    ok &= check("feed clamps negative limit to >=1 (not unlimited)",
                len(f_neg.get("events", [])) <= 1, len(f_neg.get("events", [])))
    s_neg = cl.get("/api/stats?hours=-5").json()
    ok &= check("stats clamps negative hours to >=1", s_neg.get("window_hours") == 1, s_neg.get("window_hours"))
    with f2b_core.db() as c:
        geo_cnt = c.execute("SELECT COUNT(*) FROM geo").fetchone()[0]
    ok &= check("missing mmdb & empty node IP do not poison geo table", geo_cnt == 0, geo_cnt)

    # ---- modular static assets & map timeline API --------------------------
    r_css = cl.get("/assets/aegis.css")
    ok &= check("GET /assets/aegis.css -> 200 text/css",
                r_css.status_code == 200 and "text/css" in r_css.headers.get("content-type", ""),
                (r_css.status_code, r_css.headers.get("content-type")))
    r_js = cl.get("/assets/app.js")
    ok &= check("GET /assets/app.js -> 200 application/javascript",
                r_js.status_code == 200 and "javascript" in r_js.headers.get("content-type", ""),
                (r_js.status_code, r_js.headers.get("content-type")))
    r_trav = cl.get("/assets/..%2Findex.html")
    ok &= check("GET /assets/ traversal -> 404", r_trav.status_code == 404, r_trav.status_code)
    r_missing = cl.get("/assets/does-not-exist.js")
    ok &= check("GET /assets/ missing -> 404", r_missing.status_code == 404, r_missing.status_code)

    # seed synthetic geo coordinates to exercise /api/map first_seen + /api/map/timeline
    with f2b_core.tx() as c:
        c.execute("UPDATE events SET cc='AU', country='Australia', city='Sydney', lat=-33.86, lon=151.20"
                  " WHERE ip='1.1.1.1'")
    mp = cl.get("/api/map?hours=24").json()["points"]
    ok &= check("GET /api/map includes first_seen & last_seen",
                len(mp) == 1 and "first_seen" in mp[0] and "last_seen" in mp[0], mp)
    mtl = cl.get("/api/map/timeline?hours=24").json()
    ok &= check("GET /api/map/timeline returns chronological geo Ban events",
                len(mtl.get("events", [])) == 1 and mtl["events"][0]["ip"] == "1.1.1.1"
                and mtl.get("min_epoch", 0) > 0 and mtl.get("max_epoch", 0) >= mtl.get("min_epoch", 0),
                mtl)

print()
print("RESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
