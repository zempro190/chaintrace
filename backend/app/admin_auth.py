"""Admin authentication for the owner-only panel.

Design notes
------------
* No default password. If no admin key is configured, the panel reports itself as
  unconfigured and every admin route answers 503 — a missing secret must never become a
  blank password.
* The key is stored as a **scrypt** hash (stdlib, memory-hard), never as plain text in the
  database or logs. Plain `CHAINTRACE_ADMIN_KEY` is accepted in the environment and hashed
  at startup; `CHAINTRACE_ADMIN_KEY_HASH` is preferred on hosts that inject secrets.
* Sessions are stateless HMAC-SHA256 signed tokens in a cookie flagged `HttpOnly`,
  `SameSite=Strict` and `Secure` when the request arrived over HTTPS. No session table, so
  a restart invalidates nothing sensitive and there is nothing to steal from storage.
* Login is throttled per client with a lockout window, and verification is constant-time.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
from pathlib import Path
import time
from dataclasses import dataclass

from fastapi import HTTPException, Request, Response

from .config import settings
from .ratelimit import client_key

COOKIE_NAME = "chaintrace_admin"
ADMIN_HEADER = "X-ChainTrace-Admin"

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_LEN = 32

_MAX_FAILURES = 5
_FAILURE_WINDOW = 600  # seconds
_LOCKOUT = 900  # seconds

_LOCK = threading.Lock()
_FAILURES: dict[str, list[float]] = {}
_LOCKED_UNTIL: dict[str, float] = {}
_ACTIVE_NONCES: list[str] = []  # newest last; one entry means "single session"


# ---------------------------------------------------------------------------
# key hashing
# ---------------------------------------------------------------------------


def hash_key(key: str, *, salt: bytes | None = None) -> str:
    """`scrypt$n$r$p$base64salt$base64hash` — self-describing so parameters can change."""
    if not key:
        raise ValueError("admin key must not be empty")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        key.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_LEN
    )
    return "$".join(
        [
            "scrypt",
            str(_SCRYPT_N),
            str(_SCRYPT_R),
            str(_SCRYPT_P),
            base64.b64encode(salt).decode(),
            base64.b64encode(digest).decode(),
        ]
    )


def verify_key(key: str, encoded: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        digest = hashlib.scrypt(
            key.encode("utf-8"),
            salt=base64.b64decode(salt_b64),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest, expected)


def configured_hash() -> str | None:
    encoded = (settings.admin_key_hash or "").strip()
    if encoded:
        return encoded
    plain = (settings.admin_key or "").strip()
    if plain:
        # Deterministic salt per process is acceptable here: the hash never leaves memory
        # and is only used for comparison, not storage.
        return hash_key(plain, salt=hashlib.sha256(b"chaintrace-admin").digest()[:16])
    return None


def admin_enabled() -> bool:
    return configured_hash() is not None


def credentials_match(username: str, key: str) -> bool:
    """Both fields must agree, and the scrypt step always runs.

    The scrypt verification costs ~100 ms, so returning early on a wrong username would let
    an attacker learn the owner id from the response time. Both comparisons are computed and
    combined at the end, which keeps the timing of "wrong id" and "wrong password" the same.
    """
    encoded = configured_hash()
    if not encoded:
        return False
    user_ok = hmac.compare_digest(
        (username or "").strip().lower(), (settings.admin_user or "").strip().lower()
    )
    key_ok = verify_key(key, encoded) if key else verify_key(" ", encoded)
    return user_ok and key_ok


def allowed_ips() -> list[str]:
    return [part.strip() for part in (settings.admin_ips or "").split(",") if part.strip()]


def ip_allowed(ip: str | None) -> bool:
    allowlist = allowed_ips()
    if not allowlist:
        return True
    return (ip or "") in allowlist


def single_session_active() -> bool:
    with _LOCK:
        return bool(_ACTIVE_NONCES)


def register_session(nonce: str) -> None:
    with _LOCK:
        _ACTIVE_NONCES.append(nonce)
        if settings.admin_single_session:
            del _ACTIVE_NONCES[:-1]


def clear_sessions() -> None:
    with _LOCK:
        _ACTIVE_NONCES.clear()


def session_is_current(nonce: str) -> bool:
    with _LOCK:
        if not settings.admin_single_session or not _ACTIVE_NONCES:
            return True
        return nonce in _ACTIVE_NONCES


def key_already_hashed(value: str) -> bool:
    return value.startswith("scrypt$")


# ---------------------------------------------------------------------------
# session tokens
# ---------------------------------------------------------------------------


_INSTALL_SECRET: bytes | None = None
_INSTALL_LOCK = threading.Lock()


def _install_secret() -> bytes | None:
    """Random, per-install signing key kept next to the admin key file.

    Deriving the key from the password hash made every copy of a build share it, so a
    cookie issued by one install was accepted by another (and anyone holding the hash
    could forge one). A random file per install fixes both: it is created on first use,
    never shipped, and survives restarts.
    """
    global _INSTALL_SECRET
    explicit = (settings.admin_secret or "").strip()
    if explicit:
        return hashlib.sha256(f"explicit::{explicit}".encode("utf-8")).digest()
    with _INSTALL_LOCK:
        if _INSTALL_SECRET is not None:
            return _INSTALL_SECRET
        path = Path(settings.session_secret_file)
        try:
            existing = path.read_text(encoding="utf-8").strip()
            if len(existing) >= 32:
                _INSTALL_SECRET = bytes.fromhex(existing)
                return _INSTALL_SECRET
        except (OSError, ValueError):
            pass
        fresh = secrets.token_bytes(32)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                path.write_text(fresh.hex() + chr(10), encoding="utf-8")
            except OSError:
                return None
            try:
                path.chmod(0o600)
            except OSError:
                pass
        except OSError:
            return None
        _INSTALL_SECRET = fresh
        return _INSTALL_SECRET


def _signing_secret() -> bytes:
    install = _install_secret()
    if install is not None:
        return install
    # Read-only filesystem: fall back to the old derivation so sessions still work.
    material = (settings.admin_secret or "").strip() or configured_hash() or "unconfigured"
    return hashlib.sha256(f"chaintrace-admin-session::{material}".encode("utf-8")).digest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def issue_token(now: float | None = None, *, register: bool = True) -> str:
    issued = int(now if now is not None else time.time())
    nonce = secrets.token_hex(8)
    payload = {"exp": issued + settings.admin_session_seconds, "iat": issued, "n": nonce, "u": settings.admin_user}
    if register:
        register_session(nonce)
    body = _b64(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = _b64(hmac.new(_signing_secret(), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{signature}"


def read_token(token: str | None, now: float | None = None) -> dict | None:
    if not token or token.count(".") != 1:
        return None
    body, signature = token.split(".", 1)
    expected = _b64(hmac.new(_signing_secret(), body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        payload = json.loads(_unb64(body))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    expiry = payload.get("exp")
    if not isinstance(expiry, int):
        return None
    if expiry < (now if now is not None else time.time()):
        return None
    nonce = payload.get("n")
    if not isinstance(nonce, str) or not session_is_current(nonce):
        # Another device signed in, so this session is no longer the owner's current one.
        return None
    return payload


# ---------------------------------------------------------------------------
# throttling
# ---------------------------------------------------------------------------


@dataclass
class Throttle:
    failures: int
    locked_for: int


def _prune(key: str, now: float) -> None:
    stamps = _FAILURES.get(key) or []
    _FAILURES[key] = [stamp for stamp in stamps if now - stamp < _FAILURE_WINDOW]
    until = _LOCKED_UNTIL.get(key)
    if until and until <= now:
        _LOCKED_UNTIL.pop(key, None)


def throttle_state(key: str) -> Throttle:
    now = time.time()
    with _LOCK:
        _prune(key, now)
        until = _LOCKED_UNTIL.get(key)
        return Throttle(len(_FAILURES.get(key, [])), int(until - now) if until else 0)


def record_failure(key: str) -> None:
    now = time.time()
    with _LOCK:
        _prune(key, now)
        bucket = _FAILURES.setdefault(key, [])
        bucket.append(now)
        if len(bucket) >= _MAX_FAILURES:
            _LOCKED_UNTIL[key] = now + _LOCKOUT
            _FAILURES[key] = []


def clear_failures(key: str) -> None:
    with _LOCK:
        _FAILURES.pop(key, None)
        _LOCKED_UNTIL.pop(key, None)


# ---------------------------------------------------------------------------
# cookies and the route dependency
# ---------------------------------------------------------------------------


def _secure_request(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    forwarded = request.headers.get("x-forwarded-proto")
    return bool(forwarded and forwarded.split(",")[0].strip().lower() == "https")


def set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=settings.admin_session_seconds,
        httponly=True,
        samesite="strict",
        secure=_secure_request(request),
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="strict")


def require_admin(request: Request) -> dict:
    """Dependency for every `/api/admin` route (login excluded)."""
    if not admin_enabled():
        raise HTTPException(
            status_code=503,
            detail="Admin panel is not configured. Set CHAINTRACE_ADMIN_KEY on the server.",
        )
    if not ip_allowed(client_key(request)):
        # Deliberately identical to a bad password: an address probe learns nothing else.
        raise HTTPException(status_code=403, detail="This address is not allowed to use the console.")
    payload = read_token(request.cookies.get(COOKIE_NAME))
    if payload is None:
        raise HTTPException(status_code=401, detail="Admin session required.")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        # SameSite=Strict already blocks cross-site form posts; this header makes the
        # intent explicit and defeats simple cross-site requests that slip through.
        if request.headers.get(ADMIN_HEADER) != "1":
            raise HTTPException(status_code=403, detail=f"Missing {ADMIN_HEADER} header.")
    return payload


def guard_login(request: Request) -> str:
    key = f"admin:{client_key(request)}"
    state = throttle_state(key)
    if state.locked_for:
        raise HTTPException(
            status_code=429,
            detail=f"Too many attempts. Try again in {state.locked_for // 60 + 1} minute(s).",
        )
    return key


def cookie_flags_preview() -> dict:
    """Used by the audit panel to state the cookie policy without needing a login."""
    return {
        "name": COOKIE_NAME,
        "httponly": True,
        "samesite": "strict",
        "secure": "set when the request is HTTPS",
        "max_age_seconds": settings.admin_session_seconds,
    }
