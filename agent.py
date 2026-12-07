#!/usr/bin/env python3
"""f2b-agent — push fail2ban telemetry from a node to the central F2B WATCH.

Runs as root (needs to read /var/log/fail2ban.log + call fail2ban-client).
Tails the local fail2ban log (rotation-safe), collects live jail status,
and POSTs both to the central dashboard over HTTPS.

Design notes
------------
* Log timestamps are written in the node's LOCAL time (WIB, UTC+7 on our
  boxes). They are converted to real epoch via the system local timezone,
  never blindly treated as UTC.
* The tail position is stored as (inode, offset) in STATE_FILE. Any inode
  change / truncation / unreadable-tail resets the offset, so logrotate
  can never wedge the tailer again.
* Events that cannot be delivered are spooled to a local SQLite outbox
  (persistent across restarts) and flushed before new events, so a central
  outage does not create a data gap.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime

VERSION = "2.1.0"
BACKFILL_BYTES = 2_000_000          # ~2 MB of log on first boot
_CMD_JAIL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
STATE_DIR = "/var/lib/aegis-agent"  # created 0700 by deploy/deploy_agent.sh
LEGACY_STATE_DIR = "/var/lib/f2b-agent"
MAX_BATCH = 500                     # events per POST
SPOOL_KEEP = 50_000                 # cap the outbox

LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<ms>\d{1,6})\s+"
    r"(?P<comp>fail2ban\.\S+)\s+\[\d+\]:\s+(?P<lvl>\w+)\s+"
    r"\[(?P<jail>[^\]]+)\]\s+(?P<action>Ban|Unban|Found)\s+(?P<ip>[\da-fA-F.:]+)"
)

# Jail -> display group. recidive bans are cross-jail repeats; kept but tagged
# so the centre can avoid double counting against the per-jail numbers.
JAIL_GROUP = {"sshd": "auth", "recidive": "recidive",
              "nginx-botsearch": "web", "nginx-http-auth": "web",
              "nginx-noscript": "web", "nginx-badbots": "web",
              "nginx-req-limit": "web", "nginx-limit-req": "web",
              "postfix": "mail", "dovecot": "mail",
              "mikrotik": "net", "proxmox": "infra"}


def log(msg: str) -> None:
    sys.stderr.write(f"[agent {datetime.now():%Y-%m-%d %H:%M:%S}] {msg}\n")
    sys.stderr.flush()


class Cfg:
    def __init__(self, a: argparse.Namespace):
        self.central = a.central.rstrip("/")
        self.node = a.node
        self.key = a.key
        self.state_dir = a.state_dir
        self.log_path = a.log
        self.jails = [j.strip() for j in a.jails.split(",") if j.strip()]
        self.interval = a.interval
        self.backfill = a.backfill_bytes
        self.allow_commands = bool(getattr(a, "allow_commands", False))
        os.makedirs(self.state_dir, exist_ok=True)
        self.state_file = os.path.join(self.state_dir, "tail.state")
        self.spool_db = os.path.join(self.state_dir, "spool.db")
        self._init_spool()

    # ---------------------------------------------------------------- spool
    def _init_spool(self):
        c = sqlite3.connect(self.spool_db)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("""CREATE TABLE IF NOT EXISTS outbox(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT, payload TEXT, created REAL)""")
        c.commit()
        c.close()

    def spool(self, kind: str, payload: dict) -> None:
        c = sqlite3.connect(self.spool_db, timeout=30)
        if kind == "status":
            # Only the newest jail snapshot matters. Keeping old ones would
            # replay stale ban lists after an outage, one POST each.
            c.execute("DELETE FROM outbox WHERE kind='status'")
        c.execute("INSERT INTO outbox(kind,payload,created) VALUES(?,?,?)",
                  (kind, json.dumps(payload, separators=(",", ":")), time.time()))
        c.execute("DELETE FROM outbox WHERE id <= (SELECT MAX(id) FROM outbox) - ?",
                  (SPOOL_KEEP,))
        c.commit()
        c.close()

    def drain(self, limit: int = MAX_BATCH * 4):
        c = sqlite3.connect(self.spool_db, timeout=30)
        c.row_factory = sqlite3.Row
        rows = c.execute("SELECT * FROM outbox ORDER BY id LIMIT ?", (limit,)).fetchall()
        c.close()
        return rows

    def ack(self, ids) -> None:
        if not ids:
            return
        c = sqlite3.connect(self.spool_db, timeout=30)
        c.executemany("DELETE FROM outbox WHERE id=?", [(i,) for i in ids])
        c.commit()
        c.close()

    def spool_size(self) -> int:
        try:
            c = sqlite3.connect(self.spool_db, timeout=10)
            n = c.execute("SELECT COUNT(*) FROM outbox").fetchone()[0]
            c.close()
            return n
        except Exception:
            return -1


# ------------------------------------------------------------------ tail state
def read_state(cfg: Cfg):
    try:
        with open(cfg.state_file) as fh:
            d = json.load(fh)
        return int(d["inode"]), int(d["offset"])
    except Exception:
        return None, 0


def write_state(cfg: Cfg, inode: int, offset: int) -> None:
    tmp = cfg.state_file + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"inode": inode, "offset": offset}, fh)
    os.replace(tmp, cfg.state_file)


# ------------------------------------------------------------------ log reading
def parse_chunk(raw: bytes, strict_partial: bool = True):
    """Return (events, consumed_offset) for a raw log chunk.

    Lines are split on b"\\n" only and offsets are counted in raw bytes.
    str.splitlines() also splits on \\x0c, \\x1c, \\u2028 ... and re-encoding
    after errors="replace" changes byte lengths; either one can wedge the
    tailer on a single odd log line (attacker-controlled text reaches the
    fail2ban log, e.g. ssh usernames).
    """
    parts = raw.split(b"\n")
    tail = parts.pop()                  # bytes after the last \n (partial line)
    events, consumed = [], 0
    for i, part in enumerate(parts + ([tail] if tail and not strict_partial else [])):
        if i < len(parts):
            consumed += len(part) + 1
        line = part.decode("utf-8", "replace").rstrip("\r")
        m = LOG_RE.match(line)
        if not m:
            continue
        g = m.groupdict()
        try:
            # Log timestamps are LOCAL time. .timestamp() on a naive datetime
            # applies the system timezone (WIB = UTC+7), which is what we want.
            epoch = int(datetime.strptime(g["ts"], "%Y-%m-%d %H:%M:%S").timestamp())
        except ValueError:
            continue
        events.append({"ts": g["ts"], "epoch": epoch, "ms": int(g["ms"]),
                       "jail": g["jail"], "action": g["action"], "ip": g["ip"],
                       "group": JAIL_GROUP.get(g["jail"], "other")})
    return events, consumed


def collect_events(cfg: Cfg):
    """Read whatever is new in the log. Returns a list of event dicts."""
    try:
        with open(cfg.log_path, "rb") as fh:
            st = os.fstat(fh.fileno())
            inode, offset = read_state(cfg)
            rotated = inode is not None and inode != st.st_ino
            truncated = st.st_size < offset
            first_run = inode is None

            if first_run:
                offset = max(0, st.st_size - cfg.backfill)
                log(f"first run: backfilling last {st.st_size - offset} bytes")
            elif rotated or truncated:
                log(f"rotation/truncation detected (inode {inode}->{st.st_ino}, "
                    f"size {st.st_size} vs offset {offset}) — restarting from head")
                offset = 0

            fh.seek(offset)
            chunk = fh.read()
    except FileNotFoundError:
        return []
    except OSError as e:
        log(f"read error: {e}")
        return []

    if not chunk:
        write_state(cfg, st.st_ino, offset)
        return []

    events, consumed = parse_chunk(chunk)
    write_state(cfg, st.st_ino, offset + consumed)
    return events


# ------------------------------------------------------------------ jail status
def f2b_status(jail: str) -> dict:
    out = {"node_jail": jail, "jail": jail, "present": False,
           "currently_failed": None, "total_failed": None,
           "currently_banned": None, "total_banned": None, "banned_ips": []}
    try:
        p = subprocess.run(["fail2ban-client", "status", jail],
                           capture_output=True, text=True, timeout=15)
        txt = p.stdout or ""
    except Exception as e:
        out["error"] = str(e)
        return out
    if "Status for the jail" not in txt:
        out["error"] = (p.stderr or txt or "jail not found").strip()[:200]
        return out
    out["present"] = True
    for key, pat in (("currently_failed", r"Currently failed:\s+(\d+)"),
                     ("total_failed", r"Total failed:\s+(\d+)"),
                     ("currently_banned", r"Currently banned:\s+(\d+)"),
                     ("total_banned", r"Total banned:\s+(\d+)")):
        m = re.search(pat, txt)
        if m:
            out[key] = int(m.group(1))
    m = re.search(r"Banned IP list:\s*(.*)", txt)
    if m and m.group(1).strip():
        out["banned_ips"] = m.group(1).split()
    return out


def jail_list() -> list:
    try:
        p = subprocess.run(["fail2ban-client", "status"],
                           capture_output=True, text=True, timeout=15)
        m = re.search(r"Jail list:\s*(.*)", p.stdout or "")
        if m:
            return [j.strip() for j in m.group(1).split(",") if j.strip()]
    except Exception:
        pass
    return []


# ------------------------------------------------------------------ transport
def post(cfg: Cfg, path: str, body: dict) -> bool:
    data = json.dumps(body, separators=(",", ":")).encode()
    req = urllib.request.Request(
        cfg.central + path, data=data, method="POST",
        headers={"Content-Type": "application/json",
                 "X-API-Key": cfg.key,
                 "User-Agent": f"f2b-agent/{VERSION}",
                 "X-F2B-Node": cfg.node})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            ok = 200 <= r.status < 300
            if ok:
                try:
                    j = json.loads(r.read().decode() or "{}")
                    if isinstance(j, dict) and j.get("ok") is False:
                        log(f"central rejected batch: {j}")
                        return False
                except Exception:
                    pass
            return ok
    except urllib.error.HTTPError as e:
        log(f"POST {path} -> HTTP {e.code} {e.reason}")
        return False
    except Exception as e:
        log(f"POST {path} failed: {e}")
        return False


def flush_spool(cfg: Cfg) -> int:
    """Send spooled payloads oldest-first. Returns how many were acknowledged."""
    rows = cfg.drain()
    if not rows:
        return 0
    done = []
    events, batch_ids = [], []

    def send_events():
        if not events:
            return True
        ok = post(cfg, "/api/ingest", {"node": cfg.node, "agent": VERSION,
                                       "host": socket.gethostname(),
                                       "events": list(events)})
        if ok:
            done.extend(batch_ids)
        return ok

    for r in rows:
        p = json.loads(r["payload"])
        if r["kind"] == "events":
            events.extend(p.get("events", []))
            batch_ids.append(r["id"])
            if len(events) >= MAX_BATCH:
                if not send_events():
                    cfg.ack(done)
                    return len(done)
                events, batch_ids = [], []
        else:
            # status snapshots: only the newest matters, older ones are dropped
            try:
                ok = post(cfg, "/api/ingest/status", p)
            except Exception:
                ok = False
            if ok:
                done.append(r["id"])
    send_events()
    cfg.ack(done)
    return len(done)


# --------------------------------------------------- active response (opt-in)
def get_json(cfg: Cfg, path: str):
    req = urllib.request.Request(
        cfg.central + path, method="GET",
        headers={"X-API-Key": cfg.key,
                 "User-Agent": f"f2b-agent/{VERSION}",
                 "X-F2B-Node": cfg.node})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            if 200 <= r.status < 300:
                return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        log(f"GET {path} -> HTTP {e.code} {e.reason}")
    except Exception as e:
        log(f"GET {path} failed: {e}")
    return None


def _run_f2b(args: list) -> tuple[bool, str]:
    try:
        p = subprocess.run(["fail2ban-client"] + args,
                           capture_output=True, text=True, timeout=15, shell=False)
        out = (p.stdout or p.stderr or "").strip()[:240]
        return p.returncode == 0, out or f"exit={p.returncode}"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"[:240]


def execute_command(cmd: dict, active_jails: list) -> tuple[bool, str]:
    """Strictly validate and run a single central active-response command."""
    action = str(cmd.get("action") or "").strip()
    target = str(cmd.get("target") or "").strip()
    jail = str(cmd.get("jail") or "sshd").strip()

    if action not in ("ban", "unban", "whitelist_add", "whitelist_del"):
        return False, f"rejected unsupported action: {action}"
    try:
        if "/" in target:
            if action in ("ban", "unban"):
                return False, "CIDR target not valid for ban/unban"
            net = ipaddress.ip_network(target, strict=False)
            if net.prefixlen == 0:
                return False, "wildcard CIDR rejected"
            target = str(net)
        else:
            addr = ipaddress.ip_address(target)
            if action == "ban" and (addr.is_loopback or addr.is_unspecified or addr.is_link_local):
                return False, "protected address rejected"
            target = str(addr)
    except ValueError:
        return False, f"invalid target: {target[:48]}"

    if jail != "all" and not _CMD_JAIL_RE.match(jail):
        return False, f"invalid jail: {jail[:40]}"

    jails = [jail] if jail != "all" else ([j for j in active_jails if _CMD_JAIL_RE.match(j)] or ["sshd"])
    if action == "ban":
        return _run_f2b(["set", jails[0], "banip", target])
    if action == "unban":
        if jail != "all":
            ok, out = _run_f2b(["set", jail, "unbanip", target])
            if ok:
                return True, out
        return _run_f2b(["unban", target])
    if action == "whitelist_add":
        outs, all_ok = [], True
        for j in jails:
            ok, out = _run_f2b(["set", j, "addignoreip", target])
            all_ok &= ok
            outs.append(f"{j}:{out}")
        if "/" not in target:
            _run_f2b(["unban", target])
        return all_ok, "; ".join(outs)[:240]
    if action == "whitelist_del":
        outs, all_ok = [], True
        for j in jails:
            ok, out = _run_f2b(["set", j, "delignoreip", target])
            all_ok &= ok
            outs.append(f"{j}:{out}")
        return all_ok, "; ".join(outs)[:240]
    return False, "unhandled action"


def poll_commands(cfg: Cfg, active_jails: list) -> int:
    """Pull and execute pending active-response commands when --allow-commands is set."""
    if not cfg.allow_commands:
        return 0
    data = get_json(cfg, "/api/ingest/commands")
    cmds = (data or {}).get("commands") or []
    done = 0
    for cmd in cmds:
        cid = cmd.get("id")
        if not isinstance(cid, int):
            continue
        ok, out = execute_command(cmd, active_jails)
        log(f"cmd #{cid} {cmd.get('action')} {cmd.get('target')} -> {'ok' if ok else 'fail'}: {out}")
        post(cfg, f"/api/ingest/commands/{cid}/result", {"ok": ok, "output": out})
        done += 1
    return done


# ------------------------------------------------------------------ main loop
def run(cfg: Cfg) -> None:
    host = socket.gethostname()
    log(f"v{VERSION} node={cfg.node} host={host} central={cfg.central} "
        f"jails={cfg.jails or 'auto'} commands={'ON' if cfg.allow_commands else 'OFF'}")
    backoff = 0
    while True:
        try:
            jails = jail_list() or cfg.jails
            executed = poll_commands(cfg, jails)
            statuses = [f2b_status(j) for j in jails]
            payload = {"node": cfg.node, "host": host, "agent": VERSION,
                       "ts": int(time.time()), "jails": statuses,
                       "jail_list": jails, "spool": cfg.spool_size()}
            cfg.spool("status", payload)

            events = collect_events(cfg)
            while events:
                batch, events = events[:MAX_BATCH], events[MAX_BATCH:]
                cfg.spool("events", {"events": batch})

            sent = flush_spool(cfg)
            remaining = cfg.spool_size()
            if remaining == 0:
                backoff = 0
            else:
                backoff = min(backoff + 1, 12)
            ban_now = sum(s.get("currently_banned") or 0 for s in statuses)
            log(f"jails={len(jails)} banned={ban_now} sent={sent} "
                f"cmds={executed} spool={remaining}")
        except Exception as e:                # never die: log and keep going
            backoff = min(backoff + 1, 12)
            log(f"loop error: {type(e).__name__}: {e}")
        time.sleep(cfg.interval + min(backoff * 5, 60))


def backfill_all(cfg: Cfg) -> int:
    """Push every rotated log file already on disk, once. Idempotent centrally."""
    import glob
    import gzip
    path = cfg.log_path
    rot_re = re.compile(r"\.(\d+)(?:\.gz)?$")
    rotated = []
    for p in glob.glob(path + ".*"):
        m = rot_re.search(p)
        if m:
            rotated.append((int(m.group(1)), p))
    files = [path] + [p for _, p in sorted(rotated)]
    total, sent = 0, 0
    for f in files:
        try:
            opener = gzip.open if f.endswith(".gz") else open
            with opener(f, "rb") as fh:
                data = fh.read()
        except Exception as e:
            log(f"backfill skip {f}: {e}")
            continue
        events, _ = parse_chunk(data, strict_partial=False)
        if not events:
            log(f"backfill {f}: no events")
            continue
        dedup = {(e["epoch"], e["ms"], e["jail"], e["action"], e["ip"]): e
                 for e in events}
        rows = list(dedup.values())
        got = 0
        for i in range(0, len(rows), MAX_BATCH):
            batch = rows[i:i + MAX_BATCH]
            if post(cfg, "/api/ingest", {"node": cfg.node, "agent": VERSION,
                                         "host": socket.gethostname(),
                                         "events": batch,
                                         "backfill": True}):
                sent += len(batch)
            else:
                log(f"backfill {f}: POST failed at offset {i}")
                break
        total += len(rows)
        got = len(rows)
        log(f"backfill {f}: {got} events")
    log(f"backfill done: {total} events parsed, {sent} accepted")
    return sent


def default_state_dir() -> str:
    """New installs use STATE_DIR; keep using the legacy dir if it has a
    spool/tail state and the new one does not, so no queued events are lost."""
    def has_state(d):
        return any(os.path.exists(os.path.join(d, f))
                   for f in ("spool.db", "tail.state"))
    if not has_state(STATE_DIR) and has_state(LEGACY_STATE_DIR):
        return LEGACY_STATE_DIR
    return STATE_DIR


def main() -> int:
    env = os.environ.get
    ap = argparse.ArgumentParser(description="f2b push agent")
    ap.add_argument("--central", default=env("F2B_CENTRAL"),
                    help="https://central-origin (default: $F2B_CENTRAL)")
    ap.add_argument("--node", default=env("F2B_NODE"),
                    help="node id, e.g. server-01 (default: $F2B_NODE)")
    # Prefer $F2B_INGEST_KEY: argv is world-readable via ps / /proc/*/cmdline.
    ap.add_argument("--key", default=env("F2B_INGEST_KEY"),
                    help="ingest API key (default: $F2B_INGEST_KEY, preferred)")
    ap.add_argument("--state-dir", default=None,
                    help=f"default {STATE_DIR} (or legacy {LEGACY_STATE_DIR} "
                         "if it still holds state)")
    ap.add_argument("--log", default="/var/log/fail2ban.log")
    ap.add_argument("--jails", default="", help="comma list; empty = auto-detect")
    ap.add_argument("--interval", type=int, default=20)
    ap.add_argument("--backfill-bytes", type=int, default=BACKFILL_BYTES)
    ap.add_argument("--once", action="store_true", help="single pass, for testing")
    ap.add_argument("--backfill-all", action="store_true",
                    help="push all rotated logs on disk, then exit")
    ap.add_argument("--allow-commands", action="store_true",
                    default=env("F2B_AGENT_ALLOW_COMMANDS", "").strip().lower() in ("1", "true", "yes"),
                    help="opt-in: allow executing central active-response ban/unban/whitelist commands")
    a = ap.parse_args()
    missing = [n for n in ("central", "node", "key") if not getattr(a, n)]
    if missing:
        ap.error("missing: " + ", ".join(
            f"--{n} (or $F2B_{'INGEST_KEY' if n == 'key' else n.upper()})"
            for n in missing))
    if not a.state_dir:
        a.state_dir = default_state_dir()
    cfg = Cfg(a)
    if a.backfill_all:
        return 0 if backfill_all(cfg) >= 0 else 1
    if a.once:
        jails = jail_list() or cfg.jails
        st = [f2b_status(j) for j in jails]
        ev = collect_events(cfg)
        print(json.dumps({"node": cfg.node, "jails": st,
                          "events": len(ev), "sample": ev[:5]}, indent=2))
        return 0
    run(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
