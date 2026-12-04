#!/usr/bin/env python3
"""f2b_auth — stateless HMAC-signed session cookies + PBKDF2-SHA256 password auth.

Uses Python stdlib only (hashlib, hmac, secrets, base64, json).

Env:
  F2B_AUTH_USER           operator username (default: admin)
  F2B_AUTH_PASSWORD       plaintext password (for quick setup in 0600 aegis.env)
  F2B_AUTH_PASSWORD_HASH  preferred salted hash: pbkdf2_sha256$<iter>$<salt>$<hex>
                          generate with: python3 f2b_auth.py --hash
  F2B_SESSION_SECRET      signing key for session cookies (recommended so sessions
                          survive restarts; random per-process key if unset)
  F2B_SESSION_TTL         session lifetime in seconds (default: 43200 = 12h)
  F2B_COOKIE_SECURE       "true" | "false" | "auto" (default: auto via HTTPS/X-Forwarded-Proto)

When neither F2B_AUTH_PASSWORD nor F2B_AUTH_PASSWORD_HASH is set, built-in login
is disabled (backward-compatible with Caddy basic_auth and local dev).
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time

COOKIE_NAME = "aegis_session"
PBKDF2_ITERS = 260_000
MAX_FAILS = 5
FAIL_WINDOW_S = 300
MAX_TRACKED_IPS = 5_000
MAX_USER_LEN = 128
MAX_PASS_BYTES = 512

_EPHEMERAL_SECRET = secrets.token_bytes(32)
_DUMMY_SALT = b"aegis-timing-pad"
_rate_lock = threading.Lock()
_fails: dict[str, list[float]] = {}


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def hash_password(password: str, iterations: int = PBKDF2_ITERS) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                             salt.encode("ascii"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_password_hash(password: str, stored: str) -> bool:
    try:
        alg, iters_s, salt, expected_hex = stored.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        if iters < 10_000 or iters > 5_000_000:
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 salt.encode("ascii"), iters)
        return hmac.compare_digest(dk.hex(), expected_hex.lower())
    except Exception:
        return False


def _configured_cred() -> tuple[str, str, str]:
    user = (os.environ.get("F2B_AUTH_USER") or "admin").strip()
    pw_hash = (os.environ.get("F2B_AUTH_PASSWORD_HASH") or "").strip()
    pw_plain = (os.environ.get("F2B_AUTH_PASSWORD") or "").strip()
    return user, pw_hash, pw_plain


def auth_enabled() -> bool:
    _, pw_hash, pw_plain = _configured_cred()
    return bool(pw_hash or pw_plain)


def session_ttl() -> int:
    try:
        return max(300, int(os.environ.get("F2B_SESSION_TTL", "43200")))
    except ValueError:
        return 43200


def _signing_key() -> bytes:
    raw = (os.environ.get("F2B_SESSION_SECRET") or "").strip()
    if raw:
        return hashlib.sha256(raw.encode("utf-8")).digest()
    return _EPHEMERAL_SECRET


def _cred_fingerprint() -> str:
    """Short digest of active credentials so rotating password invalidates old tokens."""
    user, pw_hash, pw_plain = _configured_cred()
    material = f"{user}\0{pw_hash or pw_plain}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:12]


def verify_credentials(username: str, password: str) -> bool:
    exp_user, pw_hash, pw_plain = _configured_cred()
    if not (pw_hash or pw_plain):
        return False
    u = (username or "").strip()
    p = password or ""
    if len(u) > MAX_USER_LEN or len(p.encode("utf-8")) > MAX_PASS_BYTES:
        return False
    u_ok = hmac.compare_digest(u, exp_user)
    if pw_hash:
        p_ok = verify_password_hash(p, pw_hash)
    else:
        # Constant-time work factor even for plaintext env passwords
        h_in = hashlib.pbkdf2_hmac("sha256", p.encode("utf-8"), _DUMMY_SALT, 10_000)
        h_ex = hashlib.pbkdf2_hmac("sha256", pw_plain.encode("utf-8"), _DUMMY_SALT, 10_000)
        p_ok = hmac.compare_digest(h_in, h_ex)
    return bool(u_ok and p_ok)


def make_token(username: str) -> str:
    now = int(time.time())
    payload = {
        "u": username,
        "iat": now,
        "exp": now + session_ttl(),
        "v": _cred_fingerprint(),
    }
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64e(hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def read_token(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    try:
        body, sig = token.split(".", 1)
        expected = _b64e(hmac.new(_signing_key(), body.encode("ascii"), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_b64d(body).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp") or 0) <= int(time.time()):
            return None
        if not hmac.compare_digest(str(payload.get("v") or ""), _cred_fingerprint()):
            return None
        return payload
    except Exception:
        return None


# ------------------------------------------------------------ rate limiter
def check_rate_limit(client_ip: str) -> int:
    """Return 0 if allowed, or retry-after seconds if locked out."""
    now = time.time()
    cutoff = now - FAIL_WINDOW_S
    with _rate_lock:
        recent = [t for t in _fails.get(client_ip, []) if t > cutoff]
        if recent:
            _fails[client_ip] = recent
        else:
            _fails.pop(client_ip, None)
        if len(recent) >= MAX_FAILS:
            return max(1, int(recent[0] + FAIL_WINDOW_S - now))
        return 0


def record_failure(client_ip: str) -> int:
    """Record a failed login attempt; return remaining attempts before lockout."""
    now = time.time()
    cutoff = now - FAIL_WINDOW_S
    with _rate_lock:
        if len(_fails) >= MAX_TRACKED_IPS and client_ip not in _fails:
            # Prune expired buckets first; drop oldest if still over cap.
            stale = [k for k, v in _fails.items() if not v or v[-1] <= cutoff]
            for k in stale:
                _fails.pop(k, None)
            while len(_fails) >= MAX_TRACKED_IPS:
                _fails.pop(next(iter(_fails)))
        recent = [t for t in _fails.get(client_ip, []) if t > cutoff]
        recent.append(now)
        _fails[client_ip] = recent
        return max(0, MAX_FAILS - len(recent))


def clear_failures(client_ip: str) -> None:
    with _rate_lock:
        _fails.pop(client_ip, None)


def reset_rate_limits() -> None:
    """Clear all rate-limit buckets (for tests)."""
    with _rate_lock:
        _fails.clear()


def cookie_secure(request) -> bool:
    mode = (os.environ.get("F2B_COOKIE_SECURE") or "auto").strip().lower()
    if mode in ("1", "true", "yes"):
        return True
    if mode in ("0", "false", "no"):
        return False
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return proto == "https" or request.url.scheme == "https"


def main() -> int:
    if "--hash" in sys.argv:
        pw = getpass.getpass("New AEGIS password: ")
        if not pw:
            print("Password cannot be empty.", file=sys.stderr)
            return 1
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            print("Passwords do not match.", file=sys.stderr)
            return 1
        print("\nPut this in /opt/aegis/aegis.env:\n")
        print(f"F2B_AUTH_PASSWORD_HASH={hash_password(pw)}")
        print(f"F2B_SESSION_SECRET={secrets.token_hex(32)}")
        return 0
    print("Usage: python3 f2b_auth.py --hash")
    return 0


if __name__ == "__main__":
    sys.exit(main())
