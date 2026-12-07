#!/usr/bin/env python3
"""f2b_dashboard v2 — multi-node fail2ban threat monitor.

Central node tails its own log + polls its own jails, and accepts pushed
telemetry from remote agents (/api/ingest) that need no inbound access.

Env:
  F2B_NODE          local node id            (default central)
  F2B_HOST_LABEL    header label             (default AEGIS Central)
  F2B_INGEST_KEYS   "node:key,node:key"      (empty = ingest disabled)
"""
import asyncio
import hmac
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import (HTMLResponse, JSONResponse, RedirectResponse,
                               StreamingResponse)

import f2b_actions
import f2b_alerts
import f2b_auth
import f2b_core
import f2b_export
import f2b_proxy
from f2b_core import (APP_DIR, LOCAL_NODE, db, geo_lookup, init_db,
                      insert_events, tx, upsert_node)
from f2b_api import router as api_router
from f2b_insights import router as insights_router
from f2b_tail import Tailer, group_of, parse_lines

app = FastAPI(title="AEGIS", docs_url=None, redoc_url=None)

_PUBLIC_PATHS = {
    "/login", "/favicon.ico", "/api/health",
    "/api/auth/login", "/api/auth/logout", "/api/auth/me",
}


def _client_ip(request: Request) -> str:
    """Address the login rate limiter buckets on.

    The socket peer alone is wrong behind Cloudflare (every operator collapses
    into one edge bucket), and blindly trusting proxy headers is wrong when the
    origin is directly reachable (anyone can pick their own bucket). The
    decision logic and the Cloudflare ranges live in f2b_proxy.
    """
    peer = request.client.host if request.client else "unknown"
    return f2b_proxy.resolve_client_ip(
        peer,
        request.headers.get("x-forwarded-for"),
        request.headers.get("cf-connecting-ip"),
    )


@app.middleware("http")
async def session_guard(request: Request, call_next):
    path = request.url.path
    if (not f2b_auth.auth_enabled()
            or path in _PUBLIC_PATHS
            or path.startswith("/assets/")
            or path == "/api/ingest"
            or path.startswith("/api/ingest/")
            or (path.startswith("/api/export/")
                and f2b_export.feed_token_valid(request))):
        return await call_next(request)
    sess = f2b_auth.read_token(request.cookies.get(f2b_auth.COOKIE_NAME))
    if not sess:
        if path.startswith("/api/"):
            return JSONResponse({"detail": "authentication required"},
                                status_code=401,
                                headers={"Cache-Control": "no-store"})
        return RedirectResponse("/login", status_code=302,
                                headers={"Cache-Control": "no-store"})
    request.state.user = sess.get("u")
    resp = await call_next(request)
    if path == "/":
        resp.headers["Cache-Control"] = "no-store"
    return resp

# --------------------------------------------------------------- SSE hub
class Hub:
    def __init__(self):
        self.clients = set()
        self.loop = None

    def add(self):
        q = asyncio.Queue(maxsize=2000)
        self.clients.add(q)
        return q

    def drop(self, q):
        self.clients.discard(q)

    def publish(self, payload):
        for q in list(self.clients):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass


hub = Hub()
_loop = None


def publish(payload):
    """Thread-safe publish into the event loop."""
    if _loop:
        try:
            asyncio.run_coroutine_threadsafe(_pub(payload), _loop)
        except Exception:
            pass


async def _pub(payload):
    hub.publish(payload)


# --------------------------------------------------------------- local jails
JAILS = ["sshd"]


def f2b_jails() -> list:
    try:
        p = subprocess.run(["fail2ban-client", "status"],
                           capture_output=True, text=True, timeout=10)
        m = re.search(r"Jail list:\s*(.*)", p.stdout or "")
        if m:
            return [j.strip() for j in m.group(1).split(",") if j.strip()]
    except Exception:
        pass
    return JAILS


def f2b_status(jail):
    try:
        p = subprocess.run(["fail2ban-client", "status", jail],
                           capture_output=True, text=True, timeout=10)
        out = p.stdout or ""
    except Exception as e:
        return {"jail": jail, "error": str(e), "present": False}
    if "Status for the jail" not in out:
        return {"jail": jail, "present": False, "error": (p.stderr or out)[:200]}
    res = {"jail": jail, "present": True, "currently_failed": None,
           "total_failed": None, "currently_banned": None,
           "total_banned": None, "banned_ips": []}
    for key, pat in (("currently_failed", r"Currently failed:\s+(\d+)"),
                     ("total_failed", r"Total failed:\s+(\d+)"),
                     ("currently_banned", r"Currently banned:\s+(\d+)"),
                     ("total_banned", r"Total banned:\s+(\d+)")):
        m = re.search(pat, out)
        if m:
            res[key] = int(m.group(1))
    m = re.search(r"Banned IP list:\s*(.*)", out)
    if m and m.group(1).strip():
        res["banned_ips"] = m.group(1).split()
    return res


def sync_local():
    """Refresh this node's live jail snapshot + currently-banned set atomically."""
    jails = f2b_jails()
    statuses = [f2b_status(j) for j in jails]
    with tx() as c:
        c.execute("DELETE FROM banned WHERE node=?", (LOCAL_NODE,))
        now = int(time.time())
        n = 0
        for s in statuses:
            for ip in s.get("banned_ips", []):
                row = c.execute(
                    "SELECT MIN(epoch) FROM events WHERE ip=? AND action='Ban'"
                    " AND node=?", (ip, LOCAL_NODE)).fetchone()
                since = row[0] if row and row[0] else now
                c.execute("INSERT OR REPLACE INTO banned(node,ip,since,epoch)"
                          " VALUES(?,?,?,?)",
                          (LOCAL_NODE, ip,
                           datetime.fromtimestamp(since, tz=timezone.utc)
                           .strftime("%Y-%m-%d %H:%M:%S"), since))
                n += 1
    upsert_node(LOCAL_NODE, socket.gethostname(), "builtin", jails,
                json.dumps({"jails": statuses, "ts": int(time.time())},
                           separators=(",", ":")))
    return n


# --------------------------------------------------------------- ingest auth
def _keymap():
    raw = os.environ.get("F2B_INGEST_KEYS", "")
    out = {}
    for part in raw.split(","):
        part = part.strip()
        if not part or ":" not in part:
            continue
        node, key = part.split(":", 1)
        if key.strip():
            out[key.strip()] = node.strip()
    return out


def require_key(x_api_key: str = Header(default=None), x_f2b_node: str = Header(default=None)):
    km = _keymap()
    if not km:
        raise HTTPException(status_code=503, detail="ingest disabled (no keys configured)")
    matched = None
    if x_api_key:
        for k, node in km.items():
            if hmac.compare_digest(x_api_key, k):
                matched = node
    if matched is None:
        raise HTTPException(status_code=401, detail="bad ingest key")
    return matched


# --------------------------------------------------------------- ingest input
# Everything an agent sends ends up in the browser. Only accept the shapes
# fail2ban can actually produce, so a leaked node key cannot inject markup.
_NAME_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,64}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9_.-]{1,253}$")
_ACTIONS = {"Ban", "Unban", "Found"}


def _ip(v) -> str:
    s = str(v).strip()
    ipaddress.ip_address(s)             # ValueError if not an IP
    return s


def _name(v) -> str:
    s = str(v).strip()
    if not _NAME_RE.match(s):
        raise ValueError(f"bad name: {s[:40]!r}")
    return s


def _clean_event(e: dict, node: str) -> dict:
    ts = str(e["ts"])
    datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
    if e["action"] not in _ACTIONS:
        raise ValueError("bad action")
    jail = _name(e["jail"])
    grp = e.get("group")
    grp = _name(grp) if grp else group_of(jail)
    return {"ts": ts, "epoch": int(e["epoch"]), "ms": int(e.get("ms") or 0),
            "jail": jail, "action": e["action"], "ip": _ip(e["ip"]),
            "group_name": grp, "node": node}


def _clean_status(s: dict) -> dict:
    out = {"jail": _name(s.get("jail")), "present": bool(s.get("present"))}
    for k in ("currently_failed", "total_failed", "currently_banned", "total_banned"):
        v = s.get(k)
        out[k] = int(v) if isinstance(v, (int, float)) else None
    ips = []
    for ip in s.get("banned_ips") or []:
        try:
            ips.append(_ip(ip))
        except ValueError:
            continue
    out["banned_ips"] = ips
    if s.get("error"):
        out["error"] = str(s["error"])[:200]
    return out


def _payload_node(payload: dict, allowed_node: str) -> str:
    node = str(payload.get("node") or allowed_node).strip()
    if node != allowed_node:
        raise HTTPException(status_code=403, detail="key is not valid for this node")
    return node


def _replace_banned(node: str, statuses: list) -> None:
    with tx() as c:
        c.execute("DELETE FROM banned WHERE node=?", (node,))
        now = int(time.time())
        for s in statuses:
            if not s.get("present"):
                continue
            for ip in s.get("banned_ips", []):
                row = c.execute(
                    "SELECT MIN(epoch) FROM events WHERE ip=? AND action='Ban'"
                    " AND node=?", (ip, node)).fetchone()
                since = row[0] if row and row[0] else now
                c.execute("INSERT OR REPLACE INTO banned(node,ip,since,epoch)"
                          " VALUES(?,?,?,?)",
                          (node, ip,
                           datetime.fromtimestamp(since, tz=timezone.utc)
                           .strftime("%Y-%m-%d %H:%M:%S"), since))


@app.post("/api/ingest")
async def ingest(payload: dict, x_api_key: str = Header(default=None),
                 x_f2b_node: str = Header(default=None)):
    allowed_node = require_key(x_api_key, x_f2b_node)
    node = _payload_node(payload, allowed_node)
    events = payload.get("events") or []
    clean = []
    for e in events if isinstance(events, list) else []:
        try:
            clean.append(_clean_event(e, node))
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    new = await asyncio.to_thread(insert_events, clean, node)
    if new:
        try:
            await asyncio.to_thread(f2b_alerts.evaluate_events, clean, node)
        except Exception as e:
            print(f"[alert] eval error: {e}")
        for e in clean[-100:]:
            try:
                payload = dict(e)
                payload.update(await asyncio.to_thread(geo_lookup, e["ip"]))
                publish({"type": "event", "data": payload})
            except Exception:
                pass
    return {"ok": True, "node": node, "received": len(clean), "inserted": new}


@app.post("/api/ingest/status")
async def ingest_status(payload: dict, x_api_key: str = Header(default=None),
                        x_f2b_node: str = Header(default=None)):
    allowed_node = require_key(x_api_key, x_f2b_node)
    node = _payload_node(payload, allowed_node)
    jails, statuses = [], []
    for j in payload.get("jail_list") or []:
        try:
            jails.append(_name(j))
        except ValueError:
            continue
    for s in payload.get("jails") or []:
        try:
            statuses.append(_clean_status(s))
        except (TypeError, ValueError, AttributeError):
            continue
    host = str(payload.get("host") or "")
    host = host if _HOST_RE.match(host) else node
    agent = str(payload.get("agent") or "agent")
    agent = agent if _NAME_RE.match(agent) else "agent"
    spool = payload.get("spool")
    spool = spool if isinstance(spool, int) else None
    await asyncio.to_thread(upsert_node, node, host, agent, jails,
                            json.dumps({"jails": statuses, "spool": spool},
                                       separators=(",", ":")))
    await asyncio.to_thread(_replace_banned, node, statuses)
    publish({"type": "node", "data": {"node": node, "jails": statuses}})
    return {"ok": True, "node": node, "jails": len(statuses)}


app.include_router(api_router)
app.include_router(insights_router)
app.include_router(f2b_alerts.router)
app.include_router(f2b_export.router)
app.include_router(f2b_actions.router)
f2b_actions.configure(publish_fn=publish, require_key_fn=require_key)


@app.get("/api/stream")
async def stream(request: Request):
    async def gen():
        q = hub.add()
        try:
            yield ("data: " + json.dumps({"type": "hello", "data": {
                "node": LOCAL_NODE, "host": f2b_core.HOST_LABEL}}) + "\n\n")
            while True:
                if await request.is_disconnected():
                    break
                try:
                    payload = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {json.dumps(payload)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            hub.drop(q)
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


FAVICON_SVG = (
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
    "<path d='M16 2 4 7v9c0 6.8 4.9 11.8 12 14 7.1-2.2 12-7.2 12-14V7L16 2z'"
    " fill='#0a0b0d' stroke='#f97316' stroke-width='2.2' stroke-linejoin='round'/>"
    "<path d='M10.5 16.2l4.1 4.1 7-8.2' fill='none' stroke='#f97316'"
    " stroke-width='2.6' stroke-linecap='round' stroke-linejoin='round'/></svg>"
)


# --------------------------------------------------------------- browser auth
@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if not f2b_auth.auth_enabled():
        return RedirectResponse("/", status_code=302)
    if f2b_auth.read_token(request.cookies.get(f2b_auth.COOKIE_NAME)):
        return RedirectResponse("/", status_code=302)
    with open(os.path.join(APP_DIR, "static", "login.html"), encoding="utf-8") as fh:
        return HTMLResponse(fh.read(), headers={"Cache-Control": "no-store"})


@app.get("/api/auth/me")
async def auth_me(request: Request):
    enabled = f2b_auth.auth_enabled()
    sess = f2b_auth.read_token(request.cookies.get(f2b_auth.COOKIE_NAME)) if enabled else None
    return {
        "auth_enabled": enabled,
        "authenticated": (not enabled) or bool(sess),
        "user": sess.get("u") if sess else None,
        "host": f2b_core.HOST_LABEL,
        # the address the login rate limiter will bucket on — exposed so proxy
        # misconfiguration (edge IP instead of client) is visible, not silent
        "client_ip": _client_ip(request),
    }


@app.post("/api/auth/login")
async def auth_login(payload: dict, request: Request):
    if not f2b_auth.auth_enabled():
        return {"ok": True, "auth_enabled": False}
    ip = _client_ip(request)
    retry = f2b_auth.check_rate_limit(ip)
    if retry:
        return JSONResponse(
            {"detail": f"Too many failed attempts. Try again in {retry}s.",
             "retry_after": retry},
            status_code=429,
            headers={"Retry-After": str(retry), "Cache-Control": "no-store"},
        )
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    ok = await asyncio.to_thread(f2b_auth.verify_credentials, username, password)
    if not ok:
        rem = f2b_auth.record_failure(ip)
        msg = ("Invalid operator credentials"
               + (f" ({rem} attempts remaining)" if rem else " — temporarily locked"))
        return JSONResponse({"detail": msg, "remaining": rem},
                            status_code=401,
                            headers={"Cache-Control": "no-store"})
    f2b_auth.clear_failures(ip)
    token = f2b_auth.make_token(username)
    resp = JSONResponse({"ok": True, "user": username},
                        headers={"Cache-Control": "no-store"})
    resp.set_cookie(
        key=f2b_auth.COOKIE_NAME,
        value=token,
        max_age=f2b_auth.session_ttl(),
        httponly=True,
        samesite="lax",
        secure=f2b_auth.cookie_secure(request),
        path="/",
    )
    return resp


@app.post("/api/auth/logout")
async def auth_logout(request: Request):
    resp = JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})
    resp.delete_cookie(
        f2b_auth.COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=f2b_auth.cookie_secure(request),
    )
    return resp


@app.get("/favicon.ico")
async def favicon():
    """Serve the shield mark so browsers stop logging 404s."""
    p = os.path.join(APP_DIR, "static", "favicon.ico")
    if os.path.exists(p):
        from fastapi.responses import FileResponse
        return FileResponse(p)
    from fastapi.responses import Response
    return Response(content=FAVICON_SVG, media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400"})


_ASSET_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}
_ASSET_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@app.get("/assets/{name}")
async def serve_asset(name: str):
    """Serve modular frontend CSS/JS with explicit MIME types (safe on Windows/Linux)."""
    if not _ASSET_RE.match(name) or ".." in name:
        raise HTTPException(status_code=404)
    ext = os.path.splitext(name)[1].lower()
    mime = _ASSET_TYPES.get(ext)
    if not mime:
        raise HTTPException(status_code=404)
    p = os.path.join(APP_DIR, "static", "assets", name)
    if not os.path.isfile(p):
        raise HTTPException(status_code=404)
    from fastapi.responses import Response
    with open(p, "rb") as fh:
        return Response(content=fh.read(), media_type=mime,
                        headers={"Cache-Control": "no-cache"})


@app.get("/", response_class=HTMLResponse)
async def index():
    with open(os.path.join(APP_DIR, "static", "index.html"), encoding="utf-8") as fh:
        # no-store: the UI ships fixes often, and a heuristically cached page
        # makes a fixed dashboard keep looking broken to the operator.
        return HTMLResponse(fh.read(),
                            headers={"Cache-Control": "no-store, must-revalidate"})


@app.on_event("startup")
async def startup():
    global _loop
    _loop = asyncio.get_running_loop()
    hub.loop = _loop
    init_db()
    f2b_alerts.set_publisher(publish)
    tailer = Tailer(LOCAL_NODE, publish=publish, backfill_bytes=3_000_000,
                    on_events=f2b_alerts.evaluate_events)
    tailer.start()
    app.state.tailer = tailer

    async def bg():
        last_prune = 0.0
        while True:
            try:
                await asyncio.to_thread(sync_local)
            except Exception as e:
                print(f"[sync] {e}")
            try:
                await asyncio.to_thread(f2b_alerts.check_nodes)
            except Exception as e:
                print(f"[alert] node check error: {e}")
            now_m = time.monotonic()
            if now_m - last_prune >= 21600:
                try:
                    res = await asyncio.to_thread(f2b_core.prune_old_data)
                    if res.get("events_deleted") or res.get("alerts_deleted"):
                        print(f"[retention] pruned {res}")
                except Exception as e:
                    print(f"[retention] {e}")
                last_prune = now_m
            await asyncio.sleep(30)

    asyncio.create_task(bg())


@app.get("/api/tailer")
async def tailer_stats():
    t = getattr(app.state, "tailer", None)
    if not t:
        return {"ok": False}
    return {"ok": True, "node": t.node, "offset": t.offset, "inode": t.inode,
            **t.stats}
