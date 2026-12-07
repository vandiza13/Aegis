#!/usr/bin/env python3
"""f2b_actions — Active Response (Manual Ban, Unban, Whitelist, Command Queue, Audit Log).

Security model:
  - Protected by session_guard when dashboard login is enabled.
  - Fail-closed if login auth is disabled unless F2B_ACTIVE_RESPONSE=1 is explicitly set.
  - Prevents self-lockout (refuses to ban loopback, operator's own IP, or whitelisted IPs).
  - Refuses wildcard whitelists (0.0.0.0/0 or ::/0).
  - Local node commands run directly via subprocess.run(..., shell=False).
  - Remote node commands enqueue in SQLite `commands` and are pulled outbound by
    agent.py over authenticated HTTPS (/api/ingest/commands) — zero inbound ports needed.
  - Every action is permanently recorded in `audit_log`.
"""
import ipaddress
import os
import re
import subprocess
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Header, HTTPException, Request

import f2b_auth
import f2b_core
import f2b_proxy
from f2b_core import LOCAL_NODE, db, tx

router = APIRouter()

_JAIL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_NODE_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,64}$")
_VALID_ACTIONS = {"ban", "unban", "whitelist_add", "whitelist_del"}
_CMD_TTL_SEC = 86400

_publish_cb = None
_key_checker = None


def configure(publish_fn=None, require_key_fn=None):
    """Wire SSE publish & ingest key verifier from app.py."""
    global _publish_cb, _key_checker
    if publish_fn is not None:
        _publish_cb = publish_fn
    if require_key_fn is not None:
        _key_checker = require_key_fn


def active_response_enabled() -> tuple:
    """Return (enabled: bool, reason: str)."""
    raw = os.environ.get("F2B_ACTIVE_RESPONSE", "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False, "disabled by F2B_ACTIVE_RESPONSE=0"
    if raw in ("1", "true", "yes", "on"):
        return True, "enabled"
    if f2b_auth.auth_enabled():
        return True, "enabled (authenticated console)"
    return False, "requires dashboard login (or F2B_ACTIVE_RESPONSE=1)"


def dry_run_mode() -> bool:
    return os.environ.get("F2B_ACTIVE_RESPONSE_DRY_RUN", "").strip().lower() in ("1", "true", "yes", "on")


def _require_enabled():
    ok, reason = active_response_enabled()
    if not ok:
        raise HTTPException(status_code=403, detail=f"Active response unavailable: {reason}")


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    return f2b_proxy.resolve_client_ip(
        peer,
        request.headers.get("x-forwarded-for"),
        request.headers.get("cf-connecting-ip"),
    )


def _actor(request: Request) -> str:
    u = getattr(request.state, "user", None)
    if u:
        return str(u)[:64]
    return "operator"


def _now_ts():
    now = int(time.time())
    return now, datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _clean_ip(val) -> str:
    s = str(val or "").strip()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {s[:48]!r}")


def _clean_cidr(val) -> str:
    s = str(val or "").strip()
    if not s:
        raise HTTPException(status_code=400, detail="IP or CIDR required")
    if "/" not in s:
        return _clean_ip(s)
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid CIDR: {s[:48]!r}")
    if net.prefixlen == 0:
        raise HTTPException(status_code=400, detail="Wildcard CIDR (0.0.0.0/0 or ::/0) is not allowed")
    return str(net)


def _clean_jail(val, default: str = "sshd") -> str:
    s = str(val or default).strip()
    if not _JAIL_RE.match(s):
        raise HTTPException(status_code=400, detail=f"Invalid jail name: {s[:40]!r}")
    return s


def _clean_node(val) -> str:
    s = str(val or LOCAL_NODE).strip()
    if s in ("all", "*"):
        return "all"
    if not _NODE_RE.match(s):
        raise HTTPException(status_code=400, detail=f"Invalid node id: {s[:40]!r}")
    return s


def _clean_text(val, maxlen: int = 200) -> str:
    return re.sub(r"[\r\n\t]+", " ", str(val or "")).strip()[:maxlen]


def is_whitelisted(ip_str: str):
    """Return matching whitelist CIDR string if ip_str is protected, else None."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    rows = db().execute("SELECT cidr FROM whitelist").fetchall()
    for r in rows:
        try:
            net = ipaddress.ip_network(r["cidr"], strict=False)
            if addr.version == net.version and addr in net:
                return r["cidr"]
        except ValueError:
            continue
    return None


def _all_target_nodes(scope: str) -> list:
    if scope != "all":
        return [scope]
    rows = db().execute("SELECT node FROM nodes ORDER BY node").fetchall()
    nds = [r["node"] for r in rows]
    if LOCAL_NODE not in nds:
        nds.insert(0, LOCAL_NODE)
    return nds


def _local_jails_for(jail: str = None) -> list:
    if jail and jail != "all":
        return [jail]
    row = db().execute("SELECT jail_list FROM nodes WHERE node=?", (LOCAL_NODE,)).fetchone()
    if row and row["jail_list"]:
        js = [j.strip() for j in row["jail_list"].split(",") if _JAIL_RE.match(j.strip())]
        if js:
            return js
    return ["sshd"]


# ------------------------------------------------------- fail2ban-client exec
def _exec_f2b(args: list) -> tuple:
    """Execute fail2ban-client with shell=False. Replaceable in unit tests."""
    if dry_run_mode():
        return True, "dry-run: fail2ban-client " + " ".join(args)
    try:
        p = subprocess.run(
            ["fail2ban-client"] + args,
            capture_output=True, text=True, timeout=12, shell=False,
        )
        out = (p.stdout or p.stderr or "").strip()[:240]
        return p.returncode == 0, out or f"exit={p.returncode}"
    except FileNotFoundError:
        return False, "fail2ban-client not installed on central host"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"[:240]


def _run_local_command(action: str, target: str, jail: str) -> tuple:
    if action == "ban":
        return _exec_f2b(["set", jail, "banip", target])
    if action == "unban":
        if jail and jail != "all":
            ok, out = _exec_f2b(["set", jail, "unbanip", target])
            if ok:
                return True, out
        return _exec_f2b(["unban", target])
    if action == "whitelist_add":
        jails = _local_jails_for(jail)
        outs, all_ok = [], True
        for j in jails:
            ok, out = _exec_f2b(["set", j, "addignoreip", target])
            all_ok &= ok
            outs.append(f"{j}:{out}")
        # If single IP, also unban locally so operator gets immediate relief
        if "/" not in target:
            _exec_f2b(["unban", target])
        return all_ok, "; ".join(outs)[:240]
    if action == "whitelist_del":
        jails = _local_jails_for(jail)
        outs, all_ok = [], True
        for j in jails:
            ok, out = _exec_f2b(["set", j, "delignoreip", target])
            all_ok &= ok
            outs.append(f"{j}:{out}")
        return all_ok, "; ".join(outs)[:240]
    return False, f"unsupported action: {action}"


def _sync_banned_state(node: str, action: str, target: str):
    """Reflect successful ban/unban immediately in SQLite `banned` table."""
    now, ts = _now_ts()
    with tx() as c:
        if action == "ban":
            c.execute("INSERT OR REPLACE INTO banned(node,ip,since,epoch) VALUES(?,?,?,?)",
                      (node, target, ts, now))
        elif action in ("unban", "whitelist_add") and "/" not in target:
            c.execute("DELETE FROM banned WHERE node=? AND ip=?", (node, target))


def _write_audit(actor: str, action: str, node: str, target: str,
                 jail: str, reason: str, status: str, detail: str):
    now, ts = _now_ts()
    with tx() as c:
        cur = c.execute(
            "INSERT INTO audit_log(epoch,ts,actor,action,node,target,jail,reason,status,detail)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (now, ts, actor, action, node, target, jail, reason, status, detail[:300]))
        aid = cur.lastrowid
    return {
        "id": aid, "epoch": now, "ts": ts, "actor": actor, "action": action,
        "node": node, "target": target, "jail": jail, "reason": reason,
        "status": status, "detail": detail[:300],
    }


def _enqueue_or_execute(node: str, action: str, target: str, jail: str,
                        reason: str, actor: str) -> dict:
    now, ts = _now_ts()
    is_local = (node == LOCAL_NODE)
    if is_local:
        ok, res = _run_local_command(action, target, jail)
        status = "done" if ok else "failed"
        if ok:
            _sync_banned_state(node, action, target)
    else:
        status = "pending"
        res = "queued for remote agent pull"

    with tx() as c:
        cur = c.execute(
            "INSERT INTO commands(epoch,ts,node,action,target,jail,reason,actor,status,result,updated_epoch)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (now, ts, node, action, target, jail, reason, actor, status, res[:300], now))
        cid = cur.lastrowid

    cmd = {
        "id": cid, "epoch": now, "ts": ts, "node": node, "action": action,
        "target": target, "jail": jail, "reason": reason, "actor": actor,
        "status": status, "result": res[:300], "updated_epoch": now,
    }
    _write_audit(actor, action, node, target, jail, reason, status, res)
    if _publish_cb:
        try:
            _publish_cb({"type": "command", "data": cmd})
        except Exception:
            pass
    return cmd


# ----------------------------------------------------------- Operator Endpoints
@router.get("/api/actions/config")
def actions_config(request: Request):
    enabled, reason = active_response_enabled()
    return {
        "enabled": enabled,
        "dry_run": dry_run_mode(),
        "reason": reason,
        "local_node": LOCAL_NODE,
        "client_ip": _client_ip(request),
    }


@router.post("/api/actions/ban")
def action_ban(payload: dict, request: Request):
    _require_enabled()
    ip = _clean_ip(payload.get("ip"))
    node = _clean_node(payload.get("node"))
    jail = _clean_jail(payload.get("jail"), default="sshd")
    reason = _clean_text(payload.get("reason") or "Manual SOC ban")
    actor = _actor(request)

    addr = ipaddress.ip_address(ip)
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local:
        raise HTTPException(status_code=409, detail=f"Refusing to ban protected system address {ip}")
    cip = _client_ip(request)
    if cip and cip == ip:
        raise HTTPException(status_code=409, detail="Refusing to ban your own active operator IP")
    wl = is_whitelisted(ip)
    if wl:
        raise HTTPException(status_code=409, detail=f"IP {ip} is protected by whitelist entry {wl}")

    targets = _all_target_nodes(node)
    cmds = [_enqueue_or_execute(nd, "ban", ip, jail, reason, actor) for nd in targets]
    return {"ok": True, "ip": ip, "commands": cmds}


@router.post("/api/actions/unban")
def action_unban(payload: dict, request: Request):
    _require_enabled()
    ip = _clean_ip(payload.get("ip"))
    node = _clean_node(payload.get("node") or "all")
    jail = _clean_jail(payload.get("jail"), default="all") if payload.get("jail") else "all"
    reason = _clean_text(payload.get("reason") or "Manual SOC unban")
    actor = _actor(request)

    targets = _all_target_nodes(node)
    cmds = [_enqueue_or_execute(nd, "unban", ip, jail, reason, actor) for nd in targets]
    return {"ok": True, "ip": ip, "commands": cmds}


@router.get("/api/whitelist")
def list_whitelist():
    rows = db().execute(
        "SELECT cidr, note, added_by, epoch, ts FROM whitelist ORDER BY epoch DESC"
    ).fetchall()
    return {"whitelist": [dict(r) for r in rows]}


@router.post("/api/whitelist")
def add_whitelist(payload: dict, request: Request):
    _require_enabled()
    cidr = _clean_cidr(payload.get("cidr") or payload.get("ip"))
    note = _clean_text(payload.get("note") or "Trusted address")
    actor = _actor(request)
    now, ts = _now_ts()

    with tx() as c:
        c.execute(
            "INSERT OR REPLACE INTO whitelist(cidr,note,added_by,epoch,ts) VALUES(?,?,?,?,?)",
            (cidr, note, actor, now, ts))

    targets = _all_target_nodes("all")
    cmds = [_enqueue_or_execute(nd, "whitelist_add", cidr, "all", note, actor) for nd in targets]
    return {"ok": True, "cidr": cidr, "note": note, "commands": cmds}


@router.post("/api/whitelist/remove")
def remove_whitelist(payload: dict, request: Request):
    _require_enabled()
    cidr = _clean_cidr(payload.get("cidr") or payload.get("ip"))
    actor = _actor(request)
    with tx() as c:
        cur = c.execute("DELETE FROM whitelist WHERE cidr=?", (cidr,))
        deleted = cur.rowcount or 0
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Whitelist entry not found: {cidr}")
    targets = _all_target_nodes("all")
    cmds = [_enqueue_or_execute(nd, "whitelist_del", cidr, "all", "Removed from whitelist", actor)
            for nd in targets]
    return {"ok": True, "cidr": cidr, "commands": cmds}


@router.get("/api/commands")
def list_commands(limit: int = 50, node: str = None):
    lim = max(1, min(int(limit), 200))
    if node and node not in ("all", "*"):
        rows = db().execute(
            "SELECT * FROM commands WHERE node=? ORDER BY id DESC LIMIT ?", (node, lim)
        ).fetchall()
    else:
        rows = db().execute(
            "SELECT * FROM commands ORDER BY id DESC LIMIT ?", (lim,)
        ).fetchall()
    return {"commands": [dict(r) for r in rows]}


@router.get("/api/audit")
def list_audit(limit: int = 80):
    lim = max(1, min(int(limit), 300))
    rows = db().execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (lim,)
    ).fetchall()
    return {"audit": [dict(r) for r in rows]}


# ------------------------------------------------------- Remote Agent Pull API
@router.get("/api/ingest/commands")
def agent_pull_commands(x_api_key: str = Header(default=None),
                        x_f2b_node: str = Header(default=None)):
    """Remote agent polls for pending commands bound strictly to its own node key."""
    if not _key_checker:
        raise HTTPException(status_code=503, detail="ingest auth unavailable")
    node = _key_checker(x_api_key, x_f2b_node)
    now = int(time.time())
    exp_cutoff = now - _CMD_TTL_SEC

    with tx() as c:
        c.execute(
            "UPDATE commands SET status='expired', result='expired before delivery', updated_epoch=?"
            " WHERE node=? AND status='pending' AND epoch<?",
            (now, node, exp_cutoff))
        rows = c.execute(
            "SELECT id, epoch, ts, node, action, target, jail, reason"
            " FROM commands WHERE node=? AND status='pending' ORDER BY id ASC LIMIT 20",
            (node,)).fetchall()
        cmds = [dict(r) for r in rows]
        if cmds:
            c.executemany(
                "UPDATE commands SET status='running', updated_epoch=? WHERE id=?",
                [(now, r["id"]) for r in cmds])
    return {"ok": True, "node": node, "commands": cmds}


@router.post("/api/ingest/commands/{cmd_id}/result")
def agent_ack_command(cmd_id: int, payload: dict,
                      x_api_key: str = Header(default=None),
                      x_f2b_node: str = Header(default=None)):
    """Remote agent reports command execution result (strictly node-scoped)."""
    if not _key_checker:
        raise HTTPException(status_code=503, detail="ingest auth unavailable")
    node = _key_checker(x_api_key, x_f2b_node)
    row = db().execute("SELECT * FROM commands WHERE id=?", (cmd_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="command not found")
    if row["node"] != node:
        raise HTTPException(status_code=403, detail="command does not belong to this node")

    ok = bool(payload.get("ok"))
    output = _clean_text(payload.get("output") or ("ok" if ok else "failed"), maxlen=300)
    status = "done" if ok else "failed"
    now = int(time.time())

    with tx() as c:
        c.execute("UPDATE commands SET status=?, result=?, updated_epoch=? WHERE id=?",
                  (status, output, now, cmd_id))

    if ok:
        _sync_banned_state(node, row["action"], row["target"])
    _write_audit(f"agent:{node}", f"{row['action']}_ack", node, row["target"],
                 row["jail"], row["reason"] or "", status, output)

    updated = dict(row)
    updated.update({"status": status, "result": output, "updated_epoch": now})
    if _publish_cb:
        try:
            _publish_cb({"type": "command", "data": updated})
        except Exception:
            pass
    return {"ok": True, "id": cmd_id, "status": status}
