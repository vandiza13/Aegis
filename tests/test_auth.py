#!/usr/bin/env python3
"""Auth & session regression tests: login page, PBKDF2 hash, signed cookies,
rate limiting, password-rotation invalidation, logout, and agent ingest bypass."""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = tempfile.mkdtemp(prefix="aegis-auth-")
os.environ["F2B_APP_DIR"] = ROOT
os.environ["F2B_DB"] = os.path.join(WORK, "auth.db")
os.environ["F2B_MMDB"] = os.path.join(WORK, "missing.mmdb")
os.environ["F2B_LOG"] = os.path.join(WORK, "missing.log")
os.environ["F2B_NODE"] = "central"
os.environ["F2B_INGEST_KEYS"] = "web-01:k1"
os.environ["F2B_AUTH_USER"] = "soc-admin"
os.environ["F2B_SESSION_SECRET"] = "test-session-secret-0123456789"
sys.path.insert(0, ROOT)

import f2b_auth  # noqa: E402

os.environ["F2B_AUTH_PASSWORD_HASH"] = f2b_auth.hash_password("S3cur3-Pass!", iterations=20_000)
os.environ.pop("F2B_AUTH_PASSWORD", None)

from fastapi.testclient import TestClient  # noqa: E402
from app import app  # noqa: E402


def check(label, cond, extra=""):
    print(("  PASS  " if cond else "  FAIL  ") + label + (("  " + str(extra)) if extra else ""))
    return cond


ok = True
with TestClient(app) as cl:
    # ---- 1. Unauthenticated browser & API blocked --------------------------
    r = cl.get("/", follow_redirects=False)
    ok &= check("GET / redirects to /login when unauthenticated",
                r.status_code == 302 and r.headers.get("location") == "/login", r.status_code)

    r = cl.get("/login")
    ok &= check("GET /login renders login page",
                r.status_code == 200 and "AEGIS" in r.text and "By Vandiza Tech" in r.text,
                r.status_code)

    r = cl.get("/api/stats")
    ok &= check("GET /api/stats returns 401 without session", r.status_code == 401, r.status_code)

    r = cl.get("/api/health")
    ok &= check("GET /api/health stays accessible", r.status_code == 200, r.status_code)

    # ---- 2. Agent ingest bypasses browser session auth ---------------------
    r = cl.post("/api/ingest", headers={"X-API-Key": "k1"},
                json={"node": "web-01", "events": []})
    ok &= check("POST /api/ingest still works via X-API-Key", r.status_code == 200, r.status_code)

    # ---- 3. Rate limiting on repeated failures -----------------------------
    f2b_auth.reset_rate_limits()
    for i in range(5):
        r = cl.post("/api/auth/login", json={"username": "soc-admin", "password": "wrong"})
        ok &= check(f"bad password attempt {i+1} -> 401", r.status_code == 401, r.status_code)
    r = cl.post("/api/auth/login", json={"username": "soc-admin", "password": "S3cur3-Pass!"})
    ok &= check("6th attempt locked out -> 429", r.status_code == 429 and "retry-after" in r.headers,
                r.status_code)

    # ---- 4. Successful login + HttpOnly cookie + protected access ----------
    f2b_auth.reset_rate_limits()
    r = cl.post("/api/auth/login", json={"username": "soc-admin", "password": "S3cur3-Pass!"})
    sc = r.headers.get("set-cookie", "")
    ok &= check("valid login -> 200 + HttpOnly cookie",
                r.status_code == 200 and f2b_auth.COOKIE_NAME in sc and "httponly" in sc.lower(),
                sc)

    r = cl.get("/api/auth/me")
    ok &= check("/api/auth/me shows authenticated user",
                r.json().get("authenticated") is True and r.json().get("user") == "soc-admin",
                r.json())

    r = cl.get("/", follow_redirects=False)
    ok &= check("GET / serves dashboard after login", r.status_code == 200, r.status_code)

    r = cl.get("/api/stats")
    ok &= check("GET /api/stats returns 200 after login", r.status_code == 200, r.status_code)

    r = cl.get("/login", follow_redirects=False)
    ok &= check("GET /login redirects to / when already logged in",
                r.status_code == 302 and r.headers.get("location") == "/", r.status_code)

    # ---- 5. Tampered cookie rejected ---------------------------------------
    saved = cl.cookies.get(f2b_auth.COOKIE_NAME)
    cl.cookies.set(f2b_auth.COOKIE_NAME, saved[:-4] + "AAAA")
    r = cl.get("/api/stats")
    ok &= check("tampered session cookie -> 401", r.status_code == 401, r.status_code)
    cl.cookies.set(f2b_auth.COOKIE_NAME, saved)

    # ---- 6. Password rotation immediately invalidates old cookie -----------
    os.environ["F2B_AUTH_PASSWORD_HASH"] = f2b_auth.hash_password("N3w-Rotated!", iterations=20_000)
    r = cl.get("/api/stats")
    ok &= check("password rotation invalidates old cookie -> 401", r.status_code == 401, r.status_code)

    # Login with new password works
    r = cl.post("/api/auth/login", json={"username": "soc-admin", "password": "N3w-Rotated!"})
    ok &= check("login with rotated password -> 200", r.status_code == 200, r.status_code)

    # ---- 7. Logout revokes access ------------------------------------------
    r = cl.post("/api/auth/logout")
    ok &= check("POST /api/auth/logout -> 200", r.status_code == 200, r.status_code)
    r = cl.get("/api/stats")
    ok &= check("GET /api/stats -> 401 after logout", r.status_code == 401, r.status_code)

    # ---- 8. X-Forwarded-For spoofing cannot bypass rate limit --------------
    f2b_auth.reset_rate_limits()
    for i in range(5):
        r = cl.post("/api/auth/login",
                    headers={"X-Forwarded-For": f"10.0.0.{i}, 198.51.100.7"},
                    json={"username": "soc-admin", "password": "wrong"})
        ok &= check(f"xff spoof attempt {i+1} -> 401", r.status_code == 401, r.status_code)
    r = cl.post("/api/auth/login",
                headers={"X-Forwarded-For": "10.0.0.99, 198.51.100.7"},
                json={"username": "soc-admin", "password": "N3w-Rotated!"})
    ok &= check("xff spoof blocked by rightmost proxy hop -> 429", r.status_code == 429, r.status_code)

    # ---- 9. Oversized password rejected cleanly without CPU DoS ------------
    f2b_auth.reset_rate_limits()
    r = cl.post("/api/auth/login", json={"username": "soc-admin", "password": "A" * 2048})
    ok &= check("oversized password -> 401", r.status_code == 401, r.status_code)

print()
print("RESULT:", "ALL PASS" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
