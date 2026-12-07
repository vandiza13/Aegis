#!/usr/bin/env python3
"""Phase 2 regression tests: offline ASN enrichment, SOC alerting engine
(spike/repeat/offline/recovery/cooldown/webhooks), IOC exports (CSV formula
safety, JSON, plain/nginx/mikrotik/nft blocklists, F2B_FEED_TOKEN scoping),
and SQLite data retention pruning."""
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="aegis-p2-")
os.environ["F2B_DB"] = os.path.join(WORK, "data", "p2.db")
os.environ["F2B_MMDB"] = os.path.join(WORK, "missing.mmdb")
os.environ["F2B_ASN_MMDB"] = os.path.join(WORK, "missing-asn.mmdb")
os.environ["F2B_LOG"] = os.path.join(WORK, "missing.log")
os.environ["F2B_NODE"] = "central"
os.environ["F2B_INGEST_KEYS"] = "edge-01:key1"
os.environ["F2B_AUTH_USER"] = "soc"
os.environ["F2B_AUTH_PASSWORD"] = "StrongTestPass#2026"
os.environ["F2B_SESSION_SECRET"] = "test-session-secret-phase2"
os.environ["F2B_FEED_TOKEN"] = "feed-secret-token-99"
os.environ["F2B_ALERT_SPIKE_THRESHOLD"] = "4"
os.environ["F2B_ALERT_REPEAT_THRESHOLD"] = "3"
os.environ["F2B_ALERT_OFFLINE_SEC"] = "120"
os.environ["F2B_ALERT_COOLDOWN_SEC"] = "600"
os.environ["F2B_ALERT_TELEGRAM_TOKEN"] = "123456:FAKE_TG_TOKEN"
os.environ["F2B_ALERT_TELEGRAM_CHAT_ID"] = "-100999888"
os.environ["F2B_ALERT_DISCORD_WEBHOOK"] = "https://discord.example.test/api/webhooks/1/abc"
os.environ["F2B_ALERT_WEBHOOK_URL"] = "https://siem.example.test/aegis"
os.environ["F2B_ALERT_WEBHOOK_SECRET"] = "wh-hmac-secret"
sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient  # noqa: E402

import f2b_alerts  # noqa: E402
import f2b_core  # noqa: E402
from app import app  # noqa: E402


def check(label, cond, extra=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + (("  " + str(extra)) if extra else ""))
    return cond


# Capture outbound HTTP webhook deliveries without hitting external networks
delivered = []


def fake_post(url, payload, headers=None, timeout=6.0):
    delivered.append({"url": url, "payload": payload, "headers": dict(headers or {})})
    return 200


f2b_alerts._http_post = fake_post

# Fake offline ASN reader to verify live MMDB enrichment & backfill
class FakeAsnReader:
    _map = {
        "198.51.100.10": {"autonomous_system_number": 14061,
                          "autonomous_system_organization": "DigitalOcean, LLC"},
        "203.0.113.20": {"autonomous_system_number": 45102,
                         "autonomous_system_organization": "=CMD|' /C calc'!A0"},  # formula test
        "2001:db8::55": {"autonomous_system_number": 16276,
                         "autonomous_system_organization": "OVH SAS"},
    }

    def get(self, ip):
        return self._map.get(ip)


f2b_core._asn_reader = FakeAsnReader()
f2b_core._asn_failed = False

now = int(time.time())
ts = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
ok = True

with TestClient(app) as cl:
    # 1. Headless feed token security checks BEFORE browser login
    r = cl.get("/api/export/blocklist.txt")
    ok &= check("export requires auth without session or token -> 401", r.status_code == 401, r.status_code)
    r = cl.get("/api/export/blocklist.txt", headers={"Authorization": "Bearer wrong-token"})
    ok &= check("export rejects bad feed token -> 401", r.status_code == 401, r.status_code)
    r = cl.get("/api/export/blocklist.txt", headers={"Authorization": "Bearer feed-secret-token-99"})
    ok &= check("export accepts valid Bearer feed token -> 200", r.status_code == 200, r.status_code)
    r = cl.get("/api/export/blocklist.txt?token=feed-secret-token-99")
    ok &= check("export accepts valid query feed token -> 200", r.status_code == 200, r.status_code)
    r = cl.get("/api/stats", headers={"Authorization": "Bearer feed-secret-token-99"})
    ok &= check("feed token cannot bypass auth on /api/stats -> 401", r.status_code == 401, r.status_code)

    # Login for dashboard checks
    lr = cl.post("/api/auth/login", json={"username": "soc", "password": "StrongTestPass#2026"})
    ok &= check("operator login succeeds", lr.status_code == 200, lr.status_code)

    # 2. Ingest events -> ASN enrichment + automatic Repeat & Spike alerts
    f2b_alerts.reset_state()
    delivered.clear()
    events = [
        {"ts": ts, "epoch": now - 10, "ms": 1, "jail": "sshd", "action": "Ban", "ip": "198.51.100.10"},
        {"ts": ts, "epoch": now - 9,  "ms": 2, "jail": "sshd", "action": "Ban", "ip": "198.51.100.10"},
        {"ts": ts, "epoch": now - 8,  "ms": 3, "jail": "sshd", "action": "Ban", "ip": "198.51.100.10"},
        {"ts": ts, "epoch": now - 7,  "ms": 4, "jail": "nginx", "action": "Ban", "ip": "203.0.113.20"},
        {"ts": ts, "epoch": now - 6,  "ms": 5, "jail": "sshd", "action": "Ban", "ip": "2001:db8::55"},
    ]
    r = cl.post("/api/ingest", headers={"X-API-Key": "key1"},
                json={"node": "edge-01", "events": events})
    ok &= check("ingest 5 events with ASN enrichment", r.status_code == 200 and r.json()["inserted"] == 5, r.json())
    cl.post("/api/ingest/status", headers={"X-API-Key": "key1"}, json={
        "node": "edge-01", "host": "edge-01.test", "jail_list": ["sshd", "nginx"],
        "jails": [{"jail": "sshd", "present": True, "currently_banned": 3,
                   "banned_ips": ["198.51.100.10", "203.0.113.20", "2001:db8::55"]}]
    })
    # Give async outbound worker thread a brief moment
    time.sleep(0.25)

    # Verify ASN enrichment across APIs
    st = cl.get("/api/stats?hours=24").json()
    ok &= check("stats reports asn_ok=True and db metrics",
                st.get("asn_ok") is True and st.get("db", {}).get("retention_days") == 90,
                (st.get("asn_ok"), st.get("db")))
    asns = {a["asn"]: a for a in st.get("top_asns", [])}
    ok &= check("stats top_asns aggregates AS14061 (3 bans)",
                14061 in asns and asns[14061]["count"] == 3 and "DigitalOcean" in asns[14061]["org"],
                asns)
    bn = {b["ip"]: b for b in cl.get("/api/banned").json()["banned"]}
    ok &= check("/api/banned includes asn & org",
                bn["198.51.100.10"]["asn"] == 14061 and bn["198.51.100.10"]["org"] == "DigitalOcean, LLC",
                bn.get("198.51.100.10"))

    # Verify automatic Spike + Repeat Offender alerts fired & persisted
    al = cl.get("/api/alerts").json()
    kinds = {a["kind"] for a in al["alerts"]}
    ok &= check("spike + repeat alerts automatically persisted",
                "spike" in kinds and "repeat" in kinds, kinds)
    ok &= check("all 3 outbound channels (telegram/discord/webhook) delivered",
                any("api.telegram.org" in d["url"] for d in delivered)
                and any("discord.example.test" in d["url"] for d in delivered)
                and any("siem.example.test" in d["url"] for d in delivered),
                [d["url"] for d in delivered])

    # Verify HMAC-SHA256 webhook signature header
    wh = next(d for d in delivered if "siem.example.test" in d["url"])
    expected_raw = json.dumps(wh["payload"], separators=(",", ":")).encode("utf-8")
    expected_sig = "sha256=" + hmac.new(b"wh-hmac-secret", expected_raw, hashlib.sha256).hexdigest()
    ok &= check("generic webhook sends valid X-AEGIS-Signature HMAC",
                wh["headers"].get("X-AEGIS-Signature") == expected_sig,
                wh["headers"].get("X-AEGIS-Signature"))

    # Verify cooldown prevents duplicate spike/repeat storm on immediate second batch
    before_cnt = len(al["alerts"])
    r2 = cl.post("/api/ingest", headers={"X-API-Key": "key1"}, json={"node": "edge-01", "events": [
        {"ts": ts, "epoch": now - 5, "ms": 9, "jail": "sshd", "action": "Ban", "ip": "198.51.100.10"},
    ]})
    ok &= check("second batch ingested", r2.status_code == 200)
    after_cnt = len(cl.get("/api/alerts").json()["alerts"])
    ok &= check("cooldown deduplicates repeat/spike alerts", after_cnt == before_cnt, (before_cnt, after_cnt))

    # 3. Node offline + recovery alert transitions
    with f2b_core.tx() as c:
        c.execute("UPDATE nodes SET last_seen=? WHERE node='edge-01'", (now - 600,))
    off_fired = f2b_alerts.check_nodes()
    ok &= check("node_offline alert fires when heartbeat stale",
                any(a["kind"] == "node_offline" and a["node"] == "edge-01" for a in off_fired), off_fired)
    off_again = f2b_alerts.check_nodes()
    ok &= check("node_offline does not re-fire while still offline", len(off_again) == 0, off_again)
    with f2b_core.tx() as c:
        c.execute("UPDATE nodes SET last_seen=? WHERE node='edge-01'", (now,))
    rec_fired = f2b_alerts.check_nodes()
    ok &= check("node_online recovery alert fires when node returns",
                any(a["kind"] == "node_online" and a["node"] == "edge-01" for a in rec_fired), rec_fired)

    # 4. Manual test alert endpoint + rate limit
    tr1 = cl.post("/api/alerts/test")
    ok &= check("POST /api/alerts/test succeeds & dispatches synchronously",
                tr1.status_code == 200 and tr1.json()["alert"]["status"] == "sent", tr1.json())
    tr2 = cl.post("/api/alerts/test")
    ok &= check("POST /api/alerts/test rate-limits rapid repeat -> 429",
                tr2.status_code == 429, tr2.status_code)

    # 5. IOC Exports (CSV formula neutralization, JSON, and 4 blocklist formats)
    csv_r = cl.get("/api/export/iocs.csv?hours=24")
    ok &= check("GET /api/export/iocs.csv -> 200 text/csv attachment",
                csv_r.status_code == 200 and "text/csv" in csv_r.headers.get("content-type", "")
                and "attachment" in csv_r.headers.get("content-disposition", ""),
                csv_r.headers.get("content-disposition"))
    ok &= check("CSV neutralizes formula injection (=CMD -> '=CMD)",
                "'=CMD|" in csv_r.text and "AS14061" in csv_r.text, csv_r.text[:320])

    json_r = cl.get("/api/export/iocs.json?hours=24")
    jb = json_r.json()
    ok &= check("GET /api/export/iocs.json returns structured bundle",
                json_r.status_code == 200 and jb["count"] == 3 and len(jb["iocs"]) == 3, jb["count"])

    plain_txt = cl.get("/api/export/blocklist.txt?format=plain&active_only=1").text
    ok &= check("blocklist plain contains IPv4 & IPv6",
                "198.51.100.10" in plain_txt and "2001:db8::55" in plain_txt)
    nginx_txt = cl.get("/api/export/blocklist.txt?format=nginx&active_only=1").text
    ok &= check("blocklist nginx emits deny directives",
                "deny 198.51.100.10;" in nginx_txt and "deny 2001:db8::55;" in nginx_txt)
    mt_txt = cl.get("/api/export/blocklist.txt?format=mikrotik&active_only=1").text
    ok &= check("blocklist mikrotik separates /ip and /ipv6 commands",
                "/ip firewall address-list add list=aegis-block address=198.51.100.10" in mt_txt
                and "/ipv6 firewall address-list add list=aegis-block address=2001:db8::55" in mt_txt)
    nft_txt = cl.get("/api/export/blocklist.txt?format=nft&active_only=1").text
    ok &= check("blocklist nft separates IPv4 and IPv6 sets",
                "aegis_block { 198.51.100.10 }" in nft_txt
                and "aegis_block6 { 2001:db8::55 }" in nft_txt)
    bad_fmt = cl.get("/api/export/blocklist.txt?format=evil")
    ok &= check("blocklist rejects invalid format -> 400", bad_fmt.status_code == 400, bad_fmt.status_code)

    # 6. SQLite retention pruning & health stats
    old_ep = now - 100 * 86400
    old_ts = datetime.fromtimestamp(old_ep, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with f2b_core.tx() as c:
        c.execute("INSERT INTO events(ts,epoch,ms,jail,action,ip,node,group_name)"
                  " VALUES(?,?,?,?,?,?,?,?)", (old_ts, old_ep, 0, "sshd", "Ban", "192.0.2.99", "edge-01", "auth"))
        c.execute("INSERT OR REPLACE INTO geo(ip,country,cc) VALUES('192.0.2.99','Test','XX')")
        c.execute("INSERT INTO alerts(epoch,ts,kind,severity,title,detail,channels,status)"
                  " VALUES(?,?,?,?,?,?,?,?)", (now - 45 * 86400, old_ts, "test", "info", "Old", "Old", "local", "logged"))
    pr = f2b_core.prune_old_data(event_days=90, alert_days=30)
    ok &= check("retention prunes expired events, alerts & orphan geo",
                pr["events_deleted"] == 1 and pr["alerts_deleted"] == 1 and pr["geo_deleted"] == 1, pr)
    h = cl.get("/api/health").json()
    ok &= check("/api/health includes operational DB & alert telemetry",
                h.get("ok") is True and h.get("db_size_bytes", 0) > 0
                and h.get("retention_days") == 90 and h.get("alerts_24h", 0) >= 4, h)

print()
print("RESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
