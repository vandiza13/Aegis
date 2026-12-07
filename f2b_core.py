#!/usr/bin/env python3
"""f2b_core — config, SQLite schema/migration, node registry, timezone, GeoIP."""
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone

# Default to the directory this file lives in, so a checkout at /opt/aegis (as
# documented in the README and the systemd unit) works without extra config.
APP_DIR = os.environ.get("F2B_APP_DIR",
                         os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(APP_DIR, "data")
DB_PATH = os.environ.get("F2B_DB", os.path.join(DATA_DIR, "f2b.db"))
MMDB_PATH = os.environ.get("F2B_MMDB", os.path.join(DATA_DIR, "dbip-city-lite.mmdb"))
ASN_MMDB_PATH = os.environ.get("F2B_ASN_MMDB", os.path.join(DATA_DIR, "dbip-asn-lite.mmdb"))
F2B_LOG = os.environ.get("F2B_LOG", "/var/log/fail2ban.log")

# local node identity
LOCAL_NODE = os.environ.get("F2B_NODE", "central")
HOST_LABEL = os.environ.get("F2B_HOST_LABEL", "AEGIS Central")
STARTED_AT = int(time.time())

# Public IP of each node, used to place the attack-arc target on the map.
# Configure with F2B_NODE_IPS="node:ip,node:ip" — never hardcode your own
# infrastructure addresses in the repository. Empty = arcs disabled.
NODE_IPS = {}


def node_ips() -> dict:
    raw = os.environ.get("F2B_NODE_IPS", "").strip()
    if not raw:
        return dict(NODE_IPS)
    out = dict(NODE_IPS)
    for part in raw.split(","):
        if ":" in part:
            n, ip = part.split(":", 1)
            if n.strip() and ip.strip():
                out[n.strip()] = ip.strip()
    return out

# Ingest auth: comma-separated "node:key" pairs. Empty = ingest disabled.
INGEST_KEYS = {}
ENGINE = os.environ.get("F2B_ENGINE", "default")

# "auth" jails ban real attackers; "recidive" is a cross-jail roll-up and must
# not be added to the auth counts, otherwise every repeat is counted twice.
ROLLUP_GROUPS = {"recidive"}


def no_rollup(alias: str = "") -> str:
    """SQL fragment that drops roll-up groups from aggregate counts."""
    col = (alias + "." if alias else "") + "group_name"
    groups = ",".join("'" + g.replace("'", "''") + "'" for g in sorted(ROLLUP_GROUPS))
    return f" AND COALESCE({col},'') NOT IN ({groups})"

_tls = threading.local()


def db():
    conn = getattr(_tls, "conn", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA synchronous=NORMAL")
        _tls.conn = conn
    return conn


@contextmanager
def tx():
    """Explicit IMMEDIATE transaction for atomic multi-statement writes."""
    c = db()
    if c.in_transaction:
        yield c
        return
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
        c.execute("COMMIT")
    except BaseException:
        if c.in_transaction:
            c.execute("ROLLBACK")
        raise


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    c = db()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ts TEXT, epoch INTEGER, jail TEXT, action TEXT, ip TEXT,
          country TEXT, cc TEXT, city TEXT, lat REAL, lon REAL);
        CREATE INDEX IF NOT EXISTS ix_epoch ON events(epoch);
        CREATE INDEX IF NOT EXISTS ix_ip ON events(ip);
        CREATE TABLE IF NOT EXISTS geo(
          ip TEXT PRIMARY KEY, country TEXT, cc TEXT, city TEXT, lat REAL, lon REAL);
        CREATE TABLE IF NOT EXISTS banned(
          ip TEXT PRIMARY KEY, since TEXT, epoch INTEGER);
        CREATE TABLE IF NOT EXISTS nodes(
          node TEXT PRIMARY KEY, host TEXT, agent TEXT, last_seen INTEGER,
          jail_list TEXT, payload TEXT);
        CREATE TABLE IF NOT EXISTS alerts(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          epoch INTEGER, ts TEXT, kind TEXT, severity TEXT,
          node TEXT, ip TEXT, title TEXT, detail TEXT,
          channels TEXT, status TEXT);
        CREATE INDEX IF NOT EXISTS ix_alerts_epoch ON alerts(epoch);
        CREATE TABLE IF NOT EXISTS whitelist(
          cidr TEXT PRIMARY KEY, note TEXT, added_by TEXT,
          epoch INTEGER, ts TEXT);
        CREATE TABLE IF NOT EXISTS commands(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          epoch INTEGER, ts TEXT, node TEXT, action TEXT,
          target TEXT, jail TEXT, reason TEXT, actor TEXT,
          status TEXT, result TEXT, updated_epoch INTEGER);
        CREATE INDEX IF NOT EXISTS ix_commands_node_status ON commands(node, status);
        CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          epoch INTEGER, ts TEXT, actor TEXT, action TEXT,
          node TEXT, target TEXT, jail TEXT, reason TEXT,
          status TEXT, detail TEXT);
        CREATE INDEX IF NOT EXISTS ix_audit_epoch ON audit_log(epoch);
    """)
    # ---- v1 -> v2 -> v3 migrations (idempotent) ----
    cols = {r[1] for r in c.execute("PRAGMA table_info(events)")}
    for col, typ in (("node", "TEXT"), ("group_name", "TEXT"), ("ms", "INTEGER"),
                     ("asn", "INTEGER"), ("org", "TEXT")):
        if col not in cols:
            c.execute(f"ALTER TABLE events ADD COLUMN {col} {typ}")
    gcols = {r[1] for r in c.execute("PRAGMA table_info(geo)")}
    for col, typ in (("asn", "INTEGER"), ("org", "TEXT")):
        if col not in gcols:
            c.execute(f"ALTER TABLE geo ADD COLUMN {col} {typ}")
    # everything that predates multi-node belongs to the local node
    c.execute("UPDATE events SET node=? WHERE node IS NULL", (LOCAL_NODE,))
    c.execute("UPDATE events SET group_name='auth' WHERE group_name IS NULL")
    c.execute("UPDATE events SET ms=0 WHERE ms IS NULL")
    # banned becomes per-node: rebuild once if the old shape is found
    bcols = {r[1] for r in c.execute("PRAGMA table_info(banned)")}
    if "node" not in bcols:
        safe_node = LOCAL_NODE.replace("'", "''")
        c.executescript("""
            ALTER TABLE banned RENAME TO banned_v1;
            CREATE TABLE banned(
              node TEXT, ip TEXT, since TEXT, epoch INTEGER,
              PRIMARY KEY(node, ip));
            INSERT INTO banned(node,ip,since,epoch)
              SELECT '""" + safe_node + """', ip, since, epoch FROM banned_v1;
            DROP TABLE banned_v1;
        """)
    # dedupe key so replaying a log range is harmless. Milliseconds are part
    # of the key because fail2ban logs them: two distinct events in the same
    # second stay distinct, while a replayed log line collapses.
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='index'"
                     " AND name='ux_event'").fetchone():
        c.execute("DELETE FROM events WHERE id NOT IN ("
                  " SELECT MIN(id) FROM events"
                  " GROUP BY node, epoch, ms, jail, action, ip)")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_event "
              "ON events(node, epoch, ms, jail, action, ip)")
    c.execute("CREATE INDEX IF NOT EXISTS ix_events_node ON events(node, epoch)")


# ------------------------------------------------------------------ timezone
_TZ_OFFSET_H = None


def tz_offset_hours() -> float:
    """Offset of the system local timezone vs UTC, in hours (WIB = 7.0)."""
    global _TZ_OFFSET_H
    if _TZ_OFFSET_H is None:
        off = -time.timezone
        if time.localtime().tm_isdst > 0:
            off = -time.altzone
        _TZ_OFFSET_H = off / 3600.0
    return _TZ_OFFSET_H


def local_from_epoch(epoch):
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc) + \
        __import__("datetime").timedelta(hours=tz_offset_hours())


# ------------------------------------------------------------------ GeoIP + ASN
_geo_lock = threading.Lock()
_reader = None
_reader_failed = False
_asn_reader = None
_asn_failed = False


def reader():
    global _reader, _reader_failed
    with _geo_lock:
        if _reader is None and not _reader_failed:
            try:
                import maxminddb
                _reader = maxminddb.open_database(MMDB_PATH)
            except Exception as e:
                _reader_failed = True
                print(f"[geo] mmdb open failed: {e}")
        return _reader


def asn_reader():
    global _asn_reader, _asn_failed
    with _geo_lock:
        if _asn_reader is None and not _asn_failed:
            if not os.path.isfile(ASN_MMDB_PATH):
                _asn_failed = True
                return None
            try:
                import maxminddb
                _asn_reader = maxminddb.open_database(ASN_MMDB_PATH)
            except Exception as e:
                _asn_failed = True
                print(f"[asn] mmdb open failed: {e}")
        return _asn_reader


def geo_ok() -> bool:
    """True when the GeoIP database is usable. Read live, not at import time."""
    return reader() is not None


def asn_ok() -> bool:
    """True when the offline ASN database is usable."""
    return asn_reader() is not None


def asn_lookup(ip):
    """Offline ASN/organization lookup via MaxMind/DB-IP ASN MMDB."""
    out = {"asn": None, "org": None}
    if not ip:
        return out
    ar = asn_reader()
    if not ar:
        return out
    try:
        d = ar.get(ip)
    except Exception:
        d = None
    if isinstance(d, dict):
        num = d.get("autonomous_system_number") or d.get("asn")
        org = d.get("autonomous_system_organization") or d.get("org")
        try:
            out["asn"] = int(num) if num is not None else None
        except (TypeError, ValueError):
            out["asn"] = None
        if isinstance(org, str) and org.strip():
            out["org"] = org.strip()[:120]
    return out


def geo_lookup(ip):
    out = {"country": None, "cc": None, "city": None, "lat": None, "lon": None,
           "asn": None, "org": None}
    if not ip:
        return out
    c = db()
    row = c.execute("SELECT country,cc,city,lat,lon,asn,org FROM geo WHERE ip=?",
                    (ip,)).fetchone()
    if row:
        d = dict(row)
        # Opportunistically backfill ASN if an ASN mmdb was installed later
        if d.get("asn") is None and asn_reader() is not None:
            a = asn_lookup(ip)
            if a["asn"] is not None or a["org"]:
                d["asn"], d["org"] = a["asn"], a["org"]
                c.execute("UPDATE geo SET asn=?, org=? WHERE ip=?",
                          (d["asn"], d["org"], ip))
        return d
    r = reader()
    ar = asn_reader()
    if not r and not ar:
        # Don't poison the geo cache with NULLs if no MMDB is installed yet.
        return out
    if r:
        try:
            d = r.get(ip)
        except Exception:
            d = None
        if d:
            country = d.get("country") or {}
            if isinstance(country, dict):
                out["cc"] = country.get("iso_code") or country.get("code")
                names = country.get("names") or {}
                out["country"] = names.get("en") if isinstance(names, dict) else None
            else:
                out["cc"] = country or d.get("country_code")
                nm = d.get("country_name")
                out["country"] = nm if isinstance(nm, str) else None
            city = d.get("city")
            if isinstance(city, dict):
                cn = city.get("names") or {}
                out["city"] = cn.get("en") if isinstance(cn, dict) else None
            elif isinstance(city, str):
                out["city"] = city
            loc = d.get("location") or {}
            if isinstance(loc, dict):
                out["lat"] = loc.get("latitude")
                out["lon"] = loc.get("longitude")
    if ar:
        a = asn_lookup(ip)
        out["asn"], out["org"] = a["asn"], a["org"]
    c.execute("INSERT OR REPLACE INTO geo(ip,country,cc,city,lat,lon,asn,org)"
              " VALUES(?,?,?,?,?,?,?,?)",
              (ip, out["country"], out["cc"], out["city"], out["lat"], out["lon"],
               out["asn"], out["org"]))
    return out


def insert_events(rows, node=None):
    """Insert event dicts idempotently in a single atomic transaction."""
    if not rows:
        return 0
    new = 0
    with tx() as c:
        for r in rows:
            g = geo_lookup(r["ip"])
            grp = r.get("group_name") or r.get("group") or "auth"
            cur = c.execute(
                "INSERT OR IGNORE INTO events"
                "(ts,epoch,ms,jail,action,ip,country,cc,city,lat,lon,asn,org,node,group_name)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r["ts"], int(r["epoch"]), int(r.get("ms") or 0), r["jail"],
                 r["action"], r["ip"],
                 g["country"], g["cc"], g["city"], g["lat"], g["lon"],
                 g.get("asn"), g.get("org"),
                 node or r.get("node") or LOCAL_NODE, grp))
            if cur.rowcount:
                new += 1
    return new


# ------------------------------------------------------- retention & DB health
def retention_days() -> int:
    try:
        return max(0, int(os.environ.get("F2B_RETENTION_DAYS", "90")))
    except ValueError:
        return 90


def alert_retention_days() -> int:
    try:
        return max(0, int(os.environ.get("F2B_ALERT_RETENTION_DAYS", "30")))
    except ValueError:
        return 30


def prune_old_data(event_days=None, alert_days=None) -> dict:
    """Prune expired events/alerts, reap orphan geo rows, and checkpoint WAL."""
    ev_days = retention_days() if event_days is None else max(0, int(event_days))
    al_days = alert_retention_days() if alert_days is None else max(0, int(alert_days))
    now = int(time.time())
    res = {"events_deleted": 0, "alerts_deleted": 0, "geo_deleted": 0}
    with tx() as c:
        if ev_days > 0:
            cutoff = now - ev_days * 86400
            cur = c.execute("DELETE FROM events WHERE epoch < ?", (cutoff,))
            res["events_deleted"] = cur.rowcount or 0
        if al_days > 0:
            al_cutoff = now - al_days * 86400
            cur = c.execute("DELETE FROM alerts WHERE epoch < ?", (al_cutoff,))
            res["alerts_deleted"] = cur.rowcount or 0
            c.execute("DELETE FROM commands WHERE status IN ('done','failed','expired') AND epoch < ?",
                      (al_cutoff,))
        if ev_days > 0:
            c.execute("DELETE FROM audit_log WHERE epoch < ?", (now - ev_days * 86400,))
        if res["events_deleted"] > 0:
            cur = c.execute(
                "DELETE FROM geo WHERE ip NOT IN (SELECT DISTINCT ip FROM events)"
                " AND ip NOT IN (SELECT DISTINCT ip FROM banned)")
            res["geo_deleted"] = cur.rowcount or 0
    try:
        c = db()
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        c.execute("PRAGMA optimize")
    except Exception:
        pass
    return res


def db_stats() -> dict:
    """Compact DB operational metrics for /api/health and dashboard footer."""
    size = 0
    for suffix in ("", "-wal", "-shm"):
        p = DB_PATH + suffix
        if os.path.isfile(p):
            try:
                size += os.path.getsize(p)
            except OSError:
                pass
    now = int(time.time())
    with db() as c:
        ev_tot = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        al_24h = c.execute("SELECT COUNT(*) FROM alerts WHERE epoch>=?",
                           (now - 86400,)).fetchone()[0]
        wl_cnt = c.execute("SELECT COUNT(*) FROM whitelist").fetchone()[0]
        cmd_pend = c.execute("SELECT COUNT(*) FROM commands WHERE status IN ('pending','running')").fetchone()[0]
    return {
        "db_size_bytes": size,
        "events_total": ev_tot,
        "alerts_24h": al_24h,
        "whitelist_count": wl_cnt,
        "pending_commands": cmd_pend,
        "retention_days": retention_days(),
        "geo_ok": geo_ok(),
        "asn_ok": asn_ok(),
    }


def upsert_node(node, host, agent, jail_list, payload):
    with db() as c:
        c.execute("INSERT INTO nodes(node,host,agent,last_seen,jail_list,payload)"
                  " VALUES(?,?,?,?,?,?) ON CONFLICT(node) DO UPDATE SET"
                  " host=excluded.host, agent=excluded.agent,"
                  " last_seen=excluded.last_seen, jail_list=excluded.jail_list,"
                  " payload=excluded.payload",
                  (node, host, agent, int(time.time()),
                   ",".join(jail_list or []), payload))


def parse_ts_local(ts: str):
    """'2026-12-04 12:49:03' (node local time) -> real UTC epoch."""
    try:
        return int(datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").timestamp())
    except ValueError:
        return None
