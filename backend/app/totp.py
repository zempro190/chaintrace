"""Time-based one-time passwords (RFC 6238), no dependencies.

Compatible with Google Authenticator, Authy, 1Password, Bitwarden, iOS Passwords and
anything else that speaks `otpauth://totp`. SHA-1, 30 second steps and 6 digits are the
defaults because that is what phone apps expect.

The secret lives in a git-ignored file next to the admin key (`.admin-totp.txt`) or in
`CHAINTRACE_ADMIN_TOTP_SECRET`, so enabling 2FA needs no restart and no environment editing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time
from pathlib import Path

STEP_SECONDS = 30
DIGITS = 6
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_LOCK = threading.Lock()
_LAST_STEP: dict[str, int] = {}


def _base32_decode(secret: str) -> bytes:
    cleaned = secret.strip().replace(" ", "").replace("-", "").upper().rstrip("=")
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    return base64.b32decode(cleaned + padding, casefold=True)


def _base32_encode(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def generate_secret() -> str:
    """160 bits of entropy, encoded the way authenticator apps want it."""
    return _base32_encode(secrets.token_bytes(20))


def code_at(secret: str, at: float | None = None) -> str:
    """The 6-digit code valid during the 30-second window containing `at`."""
    moment = time.time() if at is None else at
    counter = int(moment // STEP_SECONDS)
    digest = hmac.new(_base32_decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**DIGITS)).zfill(DIGITS)


def verify(secret: str, code: str, at: float | None = None, *, window: int = 1) -> bool:
    """Accept the current step and one step either side (clock drift).

    A code stays usable for its own 30-second window (so a fast reload or a second sign-in
    does not fail), but an *older* window stops working once a newer one has been used, which
    is what stops a shoulder-surfed code from being replayed later.
    """
    candidate = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(candidate) != DIGITS:
        return False
    moment = time.time() if at is None else at
    current = int(moment // STEP_SECONDS)
    for step in range(current - window, current + window + 1):
        if hmac.compare_digest(code_at(secret, step * STEP_SECONDS), candidate):
            with _LOCK:
                last = _LAST_STEP.get(secret, -1)
                if last > step:
                    return False  # an older code, already superseded
                _LAST_STEP[secret] = step
            return True
    return False


def provisioning_uri(secret: str, account: str, issuer: str = "CHAINTRACE") -> str:
    label = f"{issuer}:{account}"
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={issuer}"
        f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}"
    )


# ---------------------------------------------------------------------------
# storage
# ---------------------------------------------------------------------------

SECRET_FILE = "CHAINTRACE_TOTP_FILE"
DEFAULT_FILE = Path(__file__).resolve().parents[2] / ".admin-totp.txt"


def secret_path() -> Path:
    override = os.getenv(SECRET_FILE)
    return Path(override) if override else DEFAULT_FILE


def load_secret() -> str:
    """Settings (environment or .env) win, then the file, then 2FA is simply off."""
    from .config import settings  # importing it also loads .env

    from_env = (settings.admin_totp_secret or os.getenv("CHAINTRACE_ADMIN_TOTP_SECRET", "")).strip()
    if from_env:
        return from_env.replace(" ", "").upper()
    path = secret_path()
    try:
        return path.read_text(encoding="utf-8").strip().replace(" ", "").upper()
    except OSError:
        return ""


def save_secret(secret: str) -> Path:
    path = secret_path()
    path.write_text(secret + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def clear_secret() -> None:
    with _LOCK:
        _LAST_STEP.clear()
    try:
        secret_path().unlink()
    except OSError:
        pass


def is_enabled() -> bool:
    return bool(load_secret())
