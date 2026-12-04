#!/usr/bin/env python3
"""Regression test: the v1 tailer died on logrotate. Prove this one survives it."""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="aegis-test-")
os.environ["F2B_APP_DIR"] = ROOT
os.environ["F2B_DB"] = os.path.join(WORK, "rot-test.db")
os.environ["F2B_NODE"] = "rot-node"
sys.path.insert(0, ROOT)

import f2b_core
import f2b_tail

f2b_core.init_db()

LINE = ("2026-12-04 12:00:{sec:02d},123 fail2ban.actions        [1]: "
        "NOTICE  [sshd] Ban 10.0.0.{n}\n")

tmpdir = tempfile.mkdtemp()
log = os.path.join(tmpdir, "fail2ban.log")


def write(path, lines, start=0):
    with open(path, "a") as fh:
        for i in range(start, start + lines):
            fh.write(LINE.format(sec=i % 60, n=i % 250))


def count():
    with f2b_core.db() as c:
        return c.execute("select count(*) from events where node='rot-node'").fetchone()[0]


def check(label, cond, extra=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + ("  " + extra if extra else ""))
    return cond


ok = True

# ---- 1. first run backfills ----------------------------------------------
write(log, 50)
t = f2b_tail.Tailer("rot-node", path=log, backfill_bytes=10 ** 7)
t.pass_once()
ok &= check("first pass ingests existing lines", count() == 50, f"count={count()}")

# ---- 2. append is incremental --------------------------------------------
write(log, 10, start=50)
t.pass_once()
ok &= check("append is picked up", count() == 60, f"count={count()}")

# ---- 3. LOGROTATE: new smaller file, different inode ---------------------
os.rename(log, log + ".1")          # rotated away
write(log, 5, start=100)            # fresh, much smaller than old offset
before_rewinds = t.stats["rewinds"]
t.pass_once()
ok &= check("survives logrotate (inode change)", count() == 65, f"count={count()}")
ok &= check("rewind was registered", t.stats["rewinds"] == before_rewinds + 1)

# ---- 4. TRUNCATION on the same inode ------------------------------------
with open(log, "w") as fh:          # truncate in place: size 0, same inode
    pass
write(log, 3, start=200)
t.pass_once()
ok &= check("survives in-place truncation", count() == 68, f"count={count()}")

# ---- 5. partial trailing line is not consumed ---------------------------
partial = log + ".partial"
with open(partial, "w") as fh:
    fh.write(LINE.format(sec=1, n=1))
    fh.write("2026-12-04 12:00:09,123 fail2ban.actions [1]: NOTICE  [sshd] Ban 10.9")  # no \n
t2 = f2b_tail.Tailer("rot-node", path=partial, backfill_bytes=10 ** 7)
t2.pass_once()
with f2b_core.db() as c:
    n1 = c.execute("select count(*) from events where ip like '10.9%'").fetchone()[0]
ok &= check("partial line skipped", n1 == 0, f"got={n1}")
with open(partial, "a") as fh:
    fh.write(".9.9\n")               # line completes
t2.pass_once()
with f2b_core.db() as c:
    n2 = c.execute("select count(*) from events where ip='10.9.9.9'").fetchone()[0]
ok &= check("completed line ingested", n2 == 1, f"got={n2}")

# ---- 6. gaps: nothing new -> no duplicates ------------------------------
baseline = count()
for _ in range(3):
    t.pass_once()
ok &= check("idle passes add no duplicates", count() == baseline, f"count={count()}")

# ---- 7. odd bytes in a line must not wedge the tailer -------------------
# str.splitlines() used to split on \x0c / \u2028 etc. and leave a "partial"
# line that was never consumed; invalid UTF-8 shifted the byte offset.
odd = log + ".odd"
with open(odd, "wb") as fh:
    fh.write(LINE.format(sec=10, n=10).encode())
    fh.write(b"2026-12-04 12:00:11,000 fail2ban.filter [1]: INFO [sshd] "
             b"user \xe2\x80\xa8 \x0c \x1c bad \xff\xfe utf8\r\n")
    fh.write(LINE.format(sec=12, n=12).replace("10.0.0.", "10.7.0.").encode())
t3 = f2b_tail.Tailer("rot-node", path=odd, backfill_bytes=10 ** 7)
t3.pass_once()
size = os.path.getsize(odd)
ok &= check("odd line does not wedge offset", t3.offset == size,
            f"offset={t3.offset} size={size}")
with f2b_core.db() as c:
    n3 = c.execute("select count(*) from events where ip='10.7.0.12'").fetchone()[0]
ok &= check("line after odd line ingested", n3 == 1, f"got={n3}")

import agent  # noqa: E402  (stdlib only)
with open(odd, "rb") as fh:
    raw = fh.read()
ev, consumed = agent.parse_chunk(raw)
ok &= check("agent parser: offset matches bytes", consumed == len(raw),
            f"consumed={consumed} len={len(raw)}")
ok &= check("agent parser: both bans parsed", len(ev) == 2, f"got={len(ev)}")

print()
print("RESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
