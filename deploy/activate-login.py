#!/usr/bin/env python3
"""Activate the built-in AEGIS login on this host.

Run on the dashboard server as root:

    sudo /opt/f2b-dashboard/venv/bin/python /opt/f2b-dashboard/activate_login.py

What it does, in order:
  1. asks for the operator password twice (getpass — never echoed, never in
     shell history, never sent anywhere)
  2. writes F2B_AUTH_USER / F2B_AUTH_PASSWORD_HASH / F2B_SESSION_SECRET into the
     env file, keeping every other line, mode 0600 root
  3. removes the now-redundant Caddy `basic_auth` block from the AEGIS site only
     (so operators get one login gate instead of a popup plus a login page)
  4. `caddy validate` BEFORE installing, then reload; abort and restore on error
  5. restarts the dashboard service and verifies the login gate is live

Nothing is printed that could leak the password, the hash or the session secret.
"""
from __future__ import annotations

import getpass
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request

APP_DIR = os.environ.get("AEGIS_APP_DIR", "/opt/f2b-dashboard")
ENV_FILE = os.environ.get("AEGIS_ENV_FILE", os.path.join(APP_DIR, "f2b.env"))
CADDYFILE = os.environ.get("AEGIS_CADDYFILE", "/etc/caddy/Caddyfile")
SERVICE = os.environ.get("AEGIS_SERVICE", "f2b-dashboard")
SITE = os.environ.get("AEGIS_SITE", "f2b.vandiza.com")
HEALTH = "http://127.0.0.1:8000"

sys.path.insert(0, APP_DIR)
import f2b_auth  # noqa: E402


def say(msg: str) -> None:
    print(msg, flush=True)


def fail(msg: str, code: int = 1) -> None:
    print(f"ABORT: {msg}", file=sys.stderr, flush=True)
    sys.exit(code)


def strip_basic_auth(text: str, site: str) -> tuple[str, int]:
    """Remove every basic_auth { ... } block inside the given site block only."""
    # locate the site block start
    m = re.search(rf"^{re.escape(site)}\s*\{{", text, re.MULTILINE)
    if not m:
        return text, 0
    start = m.end()
    depth = 1
    i = start
    while i < len(text) and depth:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
        i += 1
    block = text[start:i]
    cleaned, n = re.subn(r"(?ms)^[ \t]*basic_auth\s*\{[^}]*\}\n?", "", block)
    return text[:start] + cleaned + text[i:], n


def write_env(values: dict[str, str]) -> None:
    lines: list[str] = []
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    keys = set(values)
    out = [ln for ln in lines
           if not any(ln.strip().startswith(k + "=") for k in keys)]
    if out and out[-1].strip():
        out.append("")
    out.append("# ---- built-in dashboard login ----")
    for k, v in values.items():
        out.append(f"{k}={v}")
    tmp = ENV_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    os.chmod(tmp, 0o600)
    shutil.chown(tmp, "root", "root")
    os.replace(tmp, ENV_FILE)


def http_get(path: str) -> int:
    try:
        with urllib.request.urlopen(HEALTH + path, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


def main() -> int:
    if os.geteuid() != 0:
        fail("must run as root (sudo)")

    say("=== AEGIS login activation ===")
    say(f"  env file : {ENV_FILE}")
    say(f"  caddyfile: {CADDYFILE}")
    say(f"  service  : {SERVICE}")

    pw = getpass.getpass("\nOperator password: ")
    if len(pw) < 12:
        fail("password must be at least 12 characters")
    if pw != getpass.getpass("Confirm password: "):
        fail("passwords do not match")

    say("\n[1/4] hashing password (PBKDF2-SHA256, 260000 iterations)")
    pw_hash = f2b_auth.hash_password(pw)
    del pw
    secret = secrets.token_hex(32)

    say("[2/4] writing credentials to the env file (0600 root)")
    write_env({
        "F2B_AUTH_USER": os.environ.get("AEGIS_AUTH_USER", "admin"),
        "F2B_AUTH_PASSWORD_HASH": pw_hash,
        "F2B_SESSION_SECRET": secret,
    })
    say("      done (values not printed)")

    say("[3/4] removing redundant Caddy basic_auth for this site")
    with open(CADDYFILE, encoding="utf-8") as fh:
        original = fh.read()
    updated, removed = strip_basic_auth(original, SITE)
    if removed:
        backup = f"{CADDYFILE}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(CADDYFILE, backup)
        candidate = CADDYFILE + ".candidate"
        with open(candidate, "w", encoding="utf-8") as fh:
            fh.write(updated)
        v = subprocess.run(["caddy", "validate", "--config", candidate,
                            "--adapter", "caddyfile"],
                           capture_output=True, text=True)
        if v.returncode != 0:
            os.unlink(candidate)
            fail("caddy validate failed, nothing changed:\n" + (v.stderr or v.stdout)[-400:])
        os.chmod(candidate, 0o644)
        shutil.chown(candidate, "root", "root")
        os.replace(candidate, CADDYFILE)
        subprocess.run(["systemctl", "reload", "caddy"], check=False)
        say(f"      removed {removed} basic_auth block(s); caddy reloaded")
        say(f"      caddyfile backup: {backup}")
    else:
        say("      no basic_auth block found for this site (already removed)")

    say("[4/4] restarting the dashboard")
    subprocess.run(["systemctl", "restart", SERVICE], check=False)
    time.sleep(6)

    active = subprocess.run(["systemctl", "is-active", SERVICE],
                            capture_output=True, text=True).stdout.strip()
    me = http_get("/api/auth/me")
    root = http_get("/")
    ingest = http_get("/api/ingest")     # GET -> 405 expected (route exists)
    say("")
    say(f"  service            : {active}")
    say(f"  GET /api/auth/me   : {me}")
    say(f"  GET /               : {root}   (302 = redirected to /login, good)")
    say(f"  GET /api/ingest     : {ingest}  (405 = bypass works, agents unaffected)")
    if active == "active" and root in (302, 307):
        say("\nLogin is LIVE. Open the dashboard and sign in with the operator password.")
        return 0
    say("\nSomething looks off — check `journalctl -u %s -n 50`." % SERVICE)
    return 1


if __name__ == "__main__":
    sys.exit(main())
