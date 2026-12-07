#!/usr/bin/env python3
"""f2b_alerts — Real-time SOC alerting engine (Telegram, Discord, Generic Webhook).

Zero external dependencies (Python stdlib only). Detects:
  - Threat Spike: >= F2B_ALERT_SPIKE_THRESHOLD bans within 5 minutes
  - Repeat Offender: >= F2B_ALERT_REPEAT_THRESHOLD bans in 24h from one IP
  - Node Offline / Recovered: node heartbeat silent > F2B_ALERT_OFFLINE_SEC

Every alert is persisted in the SQLite `alerts` table, broadcast to live SSE
dashboards (if publish hook registered), and dispatched asynchronously to any
configured outbound webhook channels with per-key cooldown deduplication.
"""
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from fastapi import APIRouter
from fastapi.responses import JSONResponse

import f2b_core
from f2b_core import db, no_rollup, tx

router = APIRouter()
NR = no_rollup()

_lock = threading.Lock()
_cooldowns = {}          # (kind, key) -> last_fired_epoch
_offline_nodes = set()   # nodes currently alerted as offline
_last_test_at = 0.0
_publish_cb = None


def set_publisher(fn):
    """Register SSE publish callback from app.py."""
    global _publish_cb
    _publish_cb = fn


def reset_state():
    """Clear in-memory cooldowns & offline tracking (for unit tests)."""
    global _last_test_at
    with _lock:
        _cooldowns.clear()
        _offline_nodes.clear()
        _last_test_at = 0.0


def _int_env(name: str, default: int, lo: int = 0, hi: int = 86400 * 7) -> int:
    try:
        v = int(os.environ.get(name, str(default)))
        return max(lo, min(hi, v))
    except ValueError:
        return default


def _valid_http_url(url: str) -> bool:
    u = (url or "").strip().lower()
    return u.startswith("https://") or u.startswith("http://")


def alert_config() -> dict:
    tg_tok = os.environ.get("F2B_ALERT_TELEGRAM_TOKEN", "").strip()
    tg_chat = os.environ.get("F2B_ALERT_TELEGRAM_CHAT_ID", "").strip()
    discord = os.environ.get("F2B_ALERT_DISCORD_WEBHOOK", "").strip()
    webhook = os.environ.get("F2B_ALERT_WEBHOOK_URL", "").strip()
    return {
        "telegram": bool(tg_tok and tg_chat),
        "discord": _valid_http_url(discord),
        "webhook": _valid_http_url(webhook),
        "spike_threshold": _int_env("F2B_ALERT_SPIKE_THRESHOLD", 15, lo=0, hi=10000),
        "repeat_threshold": _int_env("F2B_ALERT_REPEAT_THRESHOLD", 5, lo=0, hi=10000),
        "offline_sec": _int_env("F2B_ALERT_OFFLINE_SEC", 300, lo=0, hi=86400),
        "cooldown_sec": _int_env("F2B_ALERT_COOLDOWN_SEC", 300, lo=0, hi=86400),
    }


def _http_post(url: str, payload: dict, headers: dict = None, timeout: float = 6.0):
    """Low-level JSON HTTP POST (replaceable in unit tests)."""
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdrs = {"Content-Type": "application/json", "User-Agent": "AEGIS-SOC/2.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


def _send_telegram(alert: dict) -> bool:
    tok = os.environ.get("F2B_ALERT_TELEGRAM_TOKEN", "").strip()
    chat = os.environ.get("F2B_ALERT_TELEGRAM_CHAT_ID", "").strip()
    if not tok or not chat:
        return False
    sev = alert["severity"].upper()
    lines = [
        f"[{sev}] AEGIS · {alert['title']}",
        alert["detail"],
        f"Host: {f2b_core.HOST_LABEL} · Time: {alert['ts']} UTC",
    ]
    url = f"https://api.telegram.org/bot{tok}/sendMessage"
    status = _http_post(url, {
        "chat_id": chat,
        "text": "\n".join(lines),
        "disable_web_page_preview": True,
    })
    return 200 <= int(status) < 300


def _send_discord(alert: dict) -> bool:
    url = os.environ.get("F2B_ALERT_DISCORD_WEBHOOK", "").strip()
    if not _valid_http_url(url):
        return False
    colors = {"critical": 0xE53935, "high": 0xF97316, "medium": 0xEAB308, "info": 0x22C55E}
    embed = {
        "title": f"[{alert['severity'].upper()}] {alert['title']}",
        "description": alert["detail"],
        "color": colors.get(alert["severity"], 0xF97316),
        "fields": [
            {"name": "Cluster", "value": f2b_core.HOST_LABEL, "inline": True},
            {"name": "Kind", "value": alert["kind"], "inline": True},
        ],
        "footer": {"text": f"AEGIS SOC · {alert['ts']} UTC"},
    }
    if alert.get("node"):
        embed["fields"].append({"name": "Node", "value": alert["node"], "inline": True})
    if alert.get("ip"):
        embed["fields"].append({"name": "Actor IP", "value": f"`{alert['ip']}`", "inline": True})
    status = _http_post(url, {"username": "AEGIS SOC", "embeds": [embed]})
    return 200 <= int(status) < 300


def _send_webhook(alert: dict) -> bool:
    url = os.environ.get("F2B_ALERT_WEBHOOK_URL", "").strip()
    if not _valid_http_url(url):
        return False
    secret = os.environ.get("F2B_ALERT_WEBHOOK_SECRET", "").strip()
    body = {"source": "aegis", "host": f2b_core.HOST_LABEL, "alert": alert}
    headers = {}
    if secret:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        headers["X-AEGIS-Signature"] = f"sha256={sig}"
    status = _http_post(url, body, headers=headers)
    return 200 <= int(status) < 300


def _dispatch_outbound(alert_id: int, alert: dict) -> dict:
    cfg = alert_config()
    sent, failed = [], []
    for name, enabled, fn in (
        ("telegram", cfg["telegram"], _send_telegram),
        ("discord", cfg["discord"], _send_discord),
        ("webhook", cfg["webhook"], _send_webhook),
    ):
        if not enabled:
            continue
        try:
            if fn(alert):
                sent.append(name)
            else:
                failed.append(name)
        except Exception as e:
            failed.append(name)
            print(f"[alert] {name} delivery failed: {e}")

    if not sent and not failed:
        channels, status = "local", "logged"
    elif sent and not failed:
        channels, status = ",".join(sent), "sent"
    elif sent and failed:
        channels, status = ",".join(sent), "partial"
    else:
        channels, status = ",".join(failed), "failed"

    try:
        with tx() as c:
            c.execute("UPDATE alerts SET channels=?, status=? WHERE id=?",
                      (channels, status, alert_id))
    except Exception:
        pass
    return {"channels": channels, "status": status, "sent": sent, "failed": failed}


def _should_fire(kind: str, key: str, cooldown: int, now: int) -> bool:
    if cooldown <= 0:
        return True
    with _lock:
        last = _cooldowns.get((kind, key), 0)
        if now - last < cooldown:
            return False
        _cooldowns[(kind, key)] = now
        # bound memory if many unique keys fire over months
        if len(_cooldowns) > 4096:
            cutoff = now - max(cooldown, 3600)
            for k in [k for k, v in _cooldowns.items() if v < cutoff]:
                _cooldowns.pop(k, None)
        return True


def fire_alert(kind: str, severity: str, title: str, detail: str,
               node: str = None, ip: str = None,
               sync_dispatch: bool = False) -> dict:
    """Persist an alert, publish via SSE, and dispatch outbound webhooks."""
    now = int(time.time())
    ts = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    cfg = alert_config()
    has_out = cfg["telegram"] or cfg["discord"] or cfg["webhook"]
    init_status = "pending" if has_out else "logged"
    init_ch = "pending" if has_out else "local"

    with tx() as c:
        cur = c.execute(
            "INSERT INTO alerts(epoch,ts,kind,severity,node,ip,title,detail,channels,status)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (now, ts, kind, severity, node, ip, title, detail, init_ch, init_status))
        aid = cur.lastrowid

    alert = {
        "id": aid, "epoch": now, "ts": ts, "kind": kind, "severity": severity,
        "node": node, "ip": ip, "title": title, "detail": detail,
        "channels": init_ch, "status": init_status,
    }

    if _publish_cb:
        try:
            _publish_cb({"type": "alert", "data": alert})
        except Exception:
            pass

    if has_out:
        if sync_dispatch:
            res = _dispatch_outbound(aid, alert)
            alert["channels"] = res["channels"]
            alert["status"] = res["status"]
        else:
            threading.Thread(
                target=_dispatch_outbound, args=(aid, dict(alert)), daemon=True
            ).start()
    return alert


def evaluate_events(events: list, node: str = None):
    """Evaluate newly ingested Ban events against Spike & Repeat thresholds."""
    if not events:
        return []
    bans = [e for e in events if e.get("action") == "Ban"
            and (e.get("group_name") or e.get("group") or "") not in f2b_core.ROLLUP_GROUPS]
    if not bans:
        return []

    cfg = alert_config()
    now = int(time.time())
    cd = cfg["cooldown_sec"]
    fired = []
    c = db()

    # 1. Threat Spike detection (5-minute rolling window per node)
    spike_th = cfg["spike_threshold"]
    if spike_th > 0:
        nd = node or bans[0].get("node") or f2b_core.LOCAL_NODE
        cnt = c.execute(
            "SELECT COUNT(*) FROM events WHERE action='Ban' AND node=?"
            " AND epoch>=?" + NR, (nd, now - 300)).fetchone()[0]
        if cnt >= spike_th and _should_fire("spike", nd, cd, now):
            fired.append(fire_alert(
                kind="spike",
                severity="critical",
                title=f"Threat Spike on {nd}",
                detail=f"{cnt} bans triggered on node '{nd}' in the last 5 minutes (threshold: {spike_th}).",
                node=nd,
            ))

    # 2. Repeat Offender detection (24h rolling window per IP)
    rep_th = cfg["repeat_threshold"]
    if rep_th > 0:
        ips = list(dict.fromkeys(e["ip"] for e in bans if e.get("ip")))[:30]
        for ip in ips:
            row = c.execute(
                "SELECT COUNT(*) n, MAX(country) country, MAX(asn) asn, MAX(org) org,"
                " GROUP_CONCAT(DISTINCT node) nodes"
                " FROM events WHERE action='Ban' AND ip=? AND epoch>=?" + NR,
                (ip, now - 86400)).fetchone()
            n = row["n"] if row else 0
            if n >= rep_th and _should_fire("repeat", ip, cd, now):
                loc = row["country"] or "Unknown"
                net = f" · AS{row['asn']} {row['org'] or ''}".strip() if row["asn"] else ""
                nds = row["nodes"] or node or ""
                fired.append(fire_alert(
                    kind="repeat",
                    severity="high",
                    title=f"Repeat Offender {ip}",
                    detail=f"{ip} ({loc}{net}) hit {n} bans in 24h across [{nds}] (threshold: {rep_th}).",
                    node=node or (nds.split(",")[0] if nds else None),
                    ip=ip,
                ))
    return fired


def check_nodes() -> list:
    """Detect silent/offline nodes and recovery transitions."""
    cfg = alert_config()
    off_sec = cfg["offline_sec"]
    if off_sec <= 0:
        return []
    now = int(time.time())
    rows = db().execute("SELECT node, host, last_seen FROM nodes").fetchall()
    fired = []
    for r in rows:
        nd = r["node"]
        last = r["last_seen"] or 0
        age = now - last
        if age > off_sec:
            with _lock:
                already = nd in _offline_nodes
                if not already:
                    _offline_nodes.add(nd)
            if not already:
                mins = max(1, age // 60)
                fired.append(fire_alert(
                    kind="node_offline",
                    severity="critical",
                    title=f"Node Offline: {nd}",
                    detail=f"Node '{nd}' ({r['host'] or nd}) has not reported for {mins}m (threshold: {off_sec}s).",
                    node=nd,
                ))
        else:
            with _lock:
                was_off = nd in _offline_nodes
                if was_off:
                    _offline_nodes.discard(nd)
            if was_off:
                fired.append(fire_alert(
                    kind="node_online",
                    severity="info",
                    title=f"Node Recovered: {nd}",
                    detail=f"Node '{nd}' ({r['host'] or nd}) resumed telemetry heartbeat.",
                    node=nd,
                ))
    return fired


# ------------------------------------------------------------------ HTTP API
@router.get("/api/alerts")
def list_alerts(limit: int = 50):
    lim = max(1, min(int(limit), 200))
    now = int(time.time())
    with db() as c:
        rows = c.execute(
            "SELECT id, epoch, ts, kind, severity, node, ip, title, detail, channels, status"
            " FROM alerts ORDER BY id DESC LIMIT ?", (lim,)).fetchall()
        cnt24 = c.execute(
            "SELECT COUNT(*) FROM alerts WHERE epoch>=?", (now - 86400,)).fetchone()[0]
    return {
        "alerts": [dict(r) for r in rows],
        "alerts_24h": cnt24,
        "config": alert_config(),
    }


@router.post("/api/alerts/test")
def test_alert():
    """Send a manual test notification to verify configured webhook channels."""
    global _last_test_at
    now = time.monotonic()
    with _lock:
        if now - _last_test_at < 5.0:
            return JSONResponse(
                {"detail": "Please wait a few seconds before sending another test alert."},
                status_code=429,
            )
        _last_test_at = now
    cfg = alert_config()
    alert = fire_alert(
        kind="test",
        severity="info",
        title="SOC Alert Channel Verification",
        detail=f"Manual test alert triggered from AEGIS console ({f2b_core.HOST_LABEL}).",
        node=f2b_core.LOCAL_NODE,
        sync_dispatch=True,
    )
    return {"ok": True, "alert": alert, "config": cfg}
