#!/usr/bin/env python3
"""f2b_tail — rotation-safe fail2ban log tailer (inode + truncation aware).

Why this exists: the v1 tailer tracked a raw byte offset and never noticed
logrotate. fail2ban's log rotates weekly, so once the new file was shorter
than the stored offset, read() at that offset always returned b'' and
ingestion stopped forever — silently, with no traceback. This version
compares (inode, size) every pass and rewinds when either changes.
"""
import os
import re
import threading
import time
from datetime import datetime

from f2b_core import F2B_LOG, db, geo_lookup, insert_events

LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<ms>\d{1,6})\s+"
    r"(?P<comp>fail2ban\.\S+)\s+\[\d+\]:\s+(?P<lvl>\w+)\s+"
    r"\[(?P<jail>[^\]]+)\]\s+(?P<action>Ban|Unban|Found)\s+(?P<ip>[\da-fA-F.:]+)"
)

JAIL_GROUP = {"sshd": "auth", "recidive": "recidive",
              "nginx-botsearch": "web", "nginx-http-auth": "web",
              "nginx-noscript": "web", "nginx-badbots": "web",
              "nginx-req-limit": "web", "nginx-limit-req": "web",
              "postfix": "mail", "dovecot": "mail",
              "mikrotik": "net", "proxmox": "infra"}


def group_of(jail: str) -> str:
    return JAIL_GROUP.get(jail, "other")


def parse_lines(raw: bytes, strict_partial=True):
    """Parse a raw byte chunk into event dicts.

    Returns (events, consumed_bytes). consumed_bytes stops before an
    incomplete trailing line so the caller can re-read it next pass.

    Lines are split on b"\\n" only and offsets are counted in raw bytes.
    str.splitlines() also splits on \\x0c, \\x1c, \\u2028 ... and re-encoding
    after errors="replace" changes byte lengths; either one would wedge the
    tailer forever on a single odd line (attacker-controlled text such as ssh
    usernames can reach the fail2ban log).
    """
    parts = raw.split(b"\n")
    tail = parts.pop()                  # bytes after the last \n (partial line)
    events = []
    consumed = 0
    for i, part in enumerate(parts + ([tail] if tail and not strict_partial else [])):
        if i < len(parts):
            consumed += len(part) + 1
        m = LOG_RE.match(part.decode("utf-8", "replace").rstrip("\r"))
        if not m:
            continue
        g = m.groupdict()
        # fail2ban writes timestamps in the host's LOCAL time.
        # Naive .timestamp() maps them through the system tz -> correct epoch.
        try:
            epoch = int(datetime.strptime(g["ts"], "%Y-%m-%d %H:%M:%S").timestamp())
        except ValueError:
            continue
        events.append({"ts": g["ts"], "epoch": epoch, "ms": int(g["ms"]),
                       "jail": g["jail"], "action": g["action"], "ip": g["ip"],
                       "group_name": group_of(g["jail"])})
    return events, consumed


class Tailer(threading.Thread):
    daemon = True

    def __init__(self, node, path=None, backfill_bytes=3_000_000, publish=None,
                 on_events=None):
        super().__init__(name="f2b-tail", daemon=True)
        self.node = node
        self.path = path or F2B_LOG
        self.backfill = backfill_bytes
        self.publish = publish
        self.on_events = on_events
        self.offset = 0
        self.inode = None
        self.stop_flag = threading.Event()
        self.stats = {"passes": 0, "lines": 0, "inserted": 0,
                      "rewinds": 0, "last_error": None,
                      "last_pass": None, "bytes_backfilled": 0}

    # ------------------------------------------------------------ helpers
    def _rewind_if_needed(self, st):
        if self.inode is None:
            start = max(0, st.st_size - self.backfill)
            self.stats["bytes_backfilled"] = st.st_size - start
            return start
        if st.st_ino != self.inode:
            self.stats["rewinds"] += 1
            print(f"[tail] inode changed {self.inode} -> {st.st_ino} "
                  f"(rotation) — rewinding to head")
            return 0
        if st.st_size < self.offset:
            self.stats["rewinds"] += 1
            print(f"[tail] file truncated ({st.st_size} < {self.offset}) — rewinding")
            return 0
        return self.offset

    # ------------------------------------------------------------ main
    def run(self):
        while not self.stop_flag.is_set():
            try:
                self.pass_once()
            except FileNotFoundError:
                self.stats["last_error"] = "log not found"
            except Exception as e:
                self.stats["last_error"] = f"{type(e).__name__}: {e}"
                print(f"[tail] error: {e}")
            self.stats["passes"] += 1
            self.stats["last_pass"] = int(time.time())
            time.sleep(2)

    def pass_once(self):
        with open(self.path, "rb") as fh:
            st = os.fstat(fh.fileno())
            start = self._rewind_if_needed(st)
            fh.seek(start)
            chunk = fh.read()
        if not chunk:
            self.offset, self.inode = start, st.st_ino
            return 0
        events, consumed = parse_lines(chunk)
        self.offset, self.inode = start + consumed, st.st_ino
        if consumed > 0:
            self.stats["lines"] += chunk[:consumed].count(b"\n")
        if not events:
            return 0
        local = [e for e in events if e.get("node") is None]
        new = insert_events(local, node=self.node)
        self.stats["inserted"] += new
        for e in events:
            e["node"] = self.node
        if new and self.on_events and self.stats["passes"] > 0:
            try:
                self.on_events(local, self.node)
            except Exception as e:
                print(f"[tail] alert hook error: {e}")
        if self.publish:
            for e in events[-200:]:
                try:
                    # geo is needed by the map to draw the attack arc
                    payload = dict(e)
                    payload.update(geo_lookup(e["ip"]))
                    self.publish({"type": "event", "data": payload})
                except Exception:
                    pass
        return new


def backfill_rotated(node, path, publish=None):
    """Ingest existing rotated logs (current, .1, .2.gz ...) once.

    Every rotated file is parsed fully; the unique index makes re-runs
    harmless. Returns {file: inserted}.
    """
    import gzip
    import glob
    out = {}
    rot_re = re.compile(r"\.(\d+)(?:\.gz)?$")
    rotated = []
    for p in glob.glob(path + ".*"):
        m = rot_re.search(p)
        if m:
            rotated.append((int(m.group(1)), p))
    files = [path] + [p for _, p in sorted(rotated)]
    for f in files:
        try:
            opener = gzip.open if f.endswith(".gz") else open
            with opener(f, "rb") as fh:
                data = fh.read()
        except Exception as e:
            out[f] = f"error: {e}"
            continue
        events, _ = parse_lines(data, strict_partial=False)
        if not events:
            out[f] = 0
            continue
        dedup = {}
        for e in events:
            dedup[(e["epoch"], e["ms"], e["jail"], e["action"], e["ip"])] = e
        rows = [dict(v, node=node) for v in dedup.values()]
        out[f] = insert_events(rows, node=node)
    return out
