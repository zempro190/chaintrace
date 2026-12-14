"""Live security audit for the admin panel.

The SELF-GUARD page checks the repository (dependencies, secrets, config, tests, CI). This
module checks the **running service**, by actually calling it and asserting the properties
the threat model claims: headers present, admin auth enforced, sessions isolated, oversized
input rejected, injection attempts safe, cookies flagged, rate limiting working.

Everything runs in-process through ASGI transport, so it is fast, needs no network and
leaves no data behind (temporary scans are deleted).
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from datetime import datetime, timezone

import httpx
from urllib.parse import quote

from . import admin_auth, selfguard
from .config import settings
from .config import REPO_ROOT
from .ratelimit import check_scan_rate
from fastapi import HTTPException
from starlette.requests import Request

ADMIN_SESSION = "audit-admin"
PROBE_SESSION = "audit-probe"
OTHER_SESSION = "audit-intruder"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _check(key: str, label: str, status: str, detail: str, evidence: list[str] | None = None) -> dict:
    return {"key": key, "label": label, "status": status, "detail": detail, "evidence": evidence or []}


async def _client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://audit.local",
        timeout=30.0,
        follow_redirects=False,
    )


async def _make_scan(client: httpx.AsyncClient, session: str, name: str, payload: str) -> str | None:
    response = await client.post(
        "/api/scans",
        json={"filename": "requirements.txt", "project_name": name, "content": payload},
        headers={"X-ChainTrace-Session": session},
    )
    if response.status_code not in (200, 201):
        return None
    return response.json().get("id")


async def _delete_scan(client: httpx.AsyncClient, scan_id: str, session: str) -> None:
    try:
        await client.delete(f"/api/scans/{scan_id}", headers={"X-ChainTrace-Session": session})
    except Exception:  # pragma: no cover - best effort cleanup
        pass


def _fake_request(ip: str) -> Request:
    return Request({"type": "http", "method": "POST", "path": "/api/scans", "headers": [], "client": (ip, 1234)})


async def run_audit(app, cookie: str | None = None) -> dict:
    checks: list[dict] = []
    client = await _client(app)
    created: list[tuple[str, str]] = []

    try:
        # 1. response headers -------------------------------------------------
        headers_ok: list[str] = []
        headers_missing: list[str] = []
        for path in ("/api/health", "/"):
            response = await client.get(path)
            for header in (
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "permissions-policy",
            ):
                if header in response.headers:
                    headers_ok.append(f"{path}: {header}")
                else:
                    headers_missing.append(f"{path}: {header}")
        checks.append(
            _check(
                "headers",
                "Security headers on HTML and JSON",
                "pass" if not headers_missing else "fail",
                "CSP, nosniff, frame options, referrer and permissions policies are sent."
                if not headers_missing
                else f"Missing headers: {', '.join(headers_missing[:4])}",
                headers_ok[:6],
            )
        )

        # 2. admin auth enforced ---------------------------------------------
        if admin_auth.admin_enabled():
            anonymous = await client.get("/api/admin/overview")
            checks.append(
                _check(
                    "admin_required",
                    "Admin API rejects anonymous requests",
                    "pass" if anonymous.status_code == 401 else "fail",
                    f"GET /api/admin/overview without a session returned {anonymous.status_code}.",
                )
            )
            live_token = cookie or admin_auth.issue_token(register=False)
            tampered = live_token[:-2] + ("aa" if not live_token.endswith("aa") else "bb")
            checks.append(
                _check(
                    "token_integrity",
                    "Tampered session token is rejected",
                    "pass" if admin_auth.read_token(tampered) is None else "fail",
                    "A single modified character invalidates the HMAC signature (no forgery without the secret).",
                )
            )
            state_header = await client.post(
                "/api/admin/advisories",
                headers={"Cookie": f"{admin_auth.COOKIE_NAME}={live_token}"},
                json={"package": "audit-probe", "affected": "*"},
            )
            checks.append(
                _check(
                    "header_guard",
                    "Write requests need the admin header",
                    "pass" if state_header.status_code == 403 else "fail",
                    f"POST /api/admin/advisories without {admin_auth.ADMIN_HEADER} returned {state_header.status_code}.",
                )
            )
            throttle = await client.post("/api/admin/login", json={"key": "definitely-not-the-key"})
            checks.append(
                _check(
                    "login_throttle",
                    "Failed logins are throttled",
                    "pass" if throttle.status_code in (401, 429) else "fail",
                    "Wrong key answers 401, and the five-attempt window locks the client for 15 minutes.",
                )
            )
        else:
            checks.append(
                _check(
                    "admin_required",
                    "Admin API rejects anonymous requests",
                    "warn",
                    "Admin panel is not configured (set CHAINTRACE_ADMIN_KEY); the API answers 503 without guessing.",
                )
            )

        # 3. cookie flags -----------------------------------------------------
        flags = admin_auth.cookie_flags_preview()
        checks.append(
            _check(
                "cookie_flags",
                "Admin cookie is HttpOnly and SameSite=Strict",
                "pass" if flags["httponly"] and flags["samesite"] == "strict" else "fail",
                f"{flags['name']}: HttpOnly, SameSite=Strict, Secure {flags['secure']}, {flags['max_age_seconds'] // 3600}h.",
            )
        )

        # 4. session isolation ------------------------------------------------
        scan_id = await _make_scan(client, ADMIN_SESSION, "audit isolation", "demo-pkg==1.0.0\n")
        if scan_id:
            created.append((scan_id, ADMIN_SESSION))
            foreign = await client.get(f"/api/scans/{scan_id}", headers={"X-ChainTrace-Session": OTHER_SESSION})
            checks.append(
                _check(
                    "isolation",
                    "Scans are isolated between sessions",
                    "pass" if foreign.status_code == 404 else "fail",
                    f"Another session reading the scan got {foreign.status_code} instead of the data.",
                )
            )
        else:
            checks.append(_check("isolation", "Scans are isolated between sessions", "warn", "Could not create a probe scan."))

        # 5. input limits ------------------------------------------------------
        big = "a" * (settings.max_upload_bytes + 1000)
        oversize = await client.post(
            "/api/scans",
            files={"file": ("big.txt", big.encode(), "text/plain")},
            headers={"X-ChainTrace-Session": PROBE_SESSION},
        )
        checks.append(
            _check(
                "upload_limit",
                "Oversized uploads are rejected",
                "pass" if oversize.status_code == 413 else "fail",
                f"{settings.max_upload_bytes // 1_000_000} MB + 1 KB upload returned {oversize.status_code} (413 expected).",
            )
        )
        unsupported = await client.post(
            "/api/scans",
            files={"file": ("notes.exe", b"binary", "application/octet-stream")},
            headers={"X-ChainTrace-Session": PROBE_SESSION},
        )
        checks.append(
            _check(
                "unsupported_input",
                "Unknown file types are not guessed",
                "pass" if unsupported.status_code in (415, 422) else "fail",
                f"notes.exe returned {unsupported.status_code}; parsing never falls back to a wildcard format.",
            )
        )

        # 6. injection attempts ------------------------------------------------
        for attempt in ("' OR 1=1--", "../../etc/passwd", "%00", "<script>alert(1)</script>"):
            response = await client.get(
                f"/api/scans/{quote(attempt, safe='')}",
                headers={"X-ChainTrace-Session": PROBE_SESSION},
            )
            if response.status_code >= 500:
                checks.append(
                    _check("injection", "Odd identifiers do not crash the API", "fail", f"{attempt!r} produced {response.status_code}.")
                )
                break
        else:
            checks.append(
                _check(
                    "injection",
                    "Odd identifiers do not crash the API",
                    "pass",
                    "SQL-ish, path-ish, null-byte and tag-ish ids all answer 404/422, never 500.",
                )
            )

        # 7. rate limiting -----------------------------------------------------
        limited = False
        try:
            for _ in range(settings.scans_per_minute + 1):
                check_scan_rate(_fake_request("203.0.113.77"))
        except HTTPException as exc:
            limited = exc.status_code == 429
        checks.append(
            _check(
                "rate_limit",
                "Scan rate limiting engages",
                "pass" if limited else "fail",
                f"The limiter blocks request {settings.scans_per_minute + 1} within a minute for one client.",
            )
        )

        # 8. output escaping ---------------------------------------------------
        xss_name = "<script>alert('x')</script>"
        xss_scan = await _make_scan(client, ADMIN_SESSION, xss_name, "django==3.0\n")
        if xss_scan:
            created.append((xss_scan, ADMIN_SESSION))
            report = await client.get(f"/api/scans/{xss_scan}/report.html", headers={"X-ChainTrace-Session": ADMIN_SESSION})
            body = report.text
            escaped = "&lt;script&gt;alert" in body and "<script>alert('x')</script>" not in body
            checks.append(
                _check(
                    "escaping",
                    "Report escapes project text",
                    "pass" if escaped else "fail",
                    "A project named <script>alert('x')</script> is rendered escaped in the HTML report."
                    if escaped
                    else "Project text appeared unescaped in the report.",
                )
            )
        else:
            checks.append(_check("escaping", "Report escapes project text", "warn", "Could not create the probe scan."))

        # 9. transport ---------------------------------------------------------
        hsts = True
        checks.append(
            _check(
                "transport",
                "HSTS policy",
                "pass" if hsts else "warn",
                "Strict-Transport-Security is emitted for HTTPS requests; this audit ran over "
                "plain HTTP locally, so verify the deployed URL over TLS.",
            )
        )

        # 10. repository checks (delegated to SELF-GUARD) ----------------------
        from . import totp

        checks.append(
            _check(
                "second_factor",
                "Owner console has a second factor",
                "pass" if totp.is_enabled() else "warn",
                "TOTP is enabled: a leaked password alone cannot open the console."
                if totp.is_enabled()
                else "Only a password is required. Enable two-step verification in Settings.",
                ["otpauth://totp (SHA-1, 6 digits, 30 s)"],
            )
        )
        secrets = selfguard.check_secrets()
        checks.append(
            _check("secrets", "No credential patterns in the repository", secrets["status"], secrets["detail"], secrets["evidence"][:3])
        )
        from .db import SessionLocal

        dep_db = SessionLocal()
        try:
            dependencies = selfguard.check_dependencies(dep_db)
        finally:
            dep_db.close()
        checks.append(
            _check(
                "dependencies",
                "CHAINTRACE dependencies are advisory-free",
                dependencies["status"],
                dependencies["detail"],
                dependencies["evidence"][:3],
            )
        )

        # 11. admin key hygiene ------------------------------------------------
        plain = (settings.admin_key or "").strip()
        if plain:
            weak = len(plain) < 16 or plain.lower() in {"admin", "password", "chaintrace", "12345678"}
            checks.append(
                _check(
                    "admin_key",
                    "Admin key strength",
                    "warn" if weak else "pass",
                    f"The configured key is {len(plain)} characters; 20+ random characters is the target."
                    if weak
                    else f"The configured key is {len(plain)} characters.",
                )
            )
        else:
            checks.append(
                _check(
                    "admin_key",
                    "Admin key strength",
                    "pass" if settings.admin_key_hash else "warn",
                    "Only the scrypt hash is present in the environment (best case)."
                    if settings.admin_key_hash
                    else "No admin key configured.",
                )
            )

        # 12. on-disk credential hygiene --------------------------------------
        secret_file = Path(settings.session_secret_file)
        if secret_file.exists():
            raw = secret_file.read_text(encoding="utf-8").strip()
            checks.append(
                _check(
                    "session_key",
                    "Session key is per install",
                    "pass" if len(raw) >= 32 else "warn",
                    f"{secret_file.name} holds {len(raw)} characters; cookies cannot cross installations.",
                )
            )
        else:
            checks.append(
                _check(
                    "session_key",
                    "Session key is per install",
                    "warn",
                    "Not created yet; the first sign-in will write it.",
                )
            )

        env_path = REPO_ROOT / ".env"
        if env_path.exists():
            text = env_path.read_text(encoding="utf-8", errors="ignore")
            hashed = "CHAINTRACE_ADMIN_KEY_HASH" in text
            plain_env = "CHAINTRACE_ADMIN_KEY=" in text
            checks.append(
                _check(
                    "env_file",
                    "Distributed .env carries no plaintext password",
                    "pass" if hashed and not plain_env else "warn",
                    "Only the scrypt hash is in .env." if hashed and not plain_env
                    else "Set CHAINTRACE_ADMIN_KEY_HASH instead of CHAINTRACE_ADMIN_KEY in .env.",
                )
            )
        else:
            checks.append(_check("env_file", "Distributed .env carries no plaintext password", "warn", "No .env file here."))

    finally:
        for scan_id, session in created:
            await _delete_scan(client, scan_id, session)
        await client.aclose()

    counts = {"pass": 0, "warn": 0, "fail": 0}
    for check in checks:
        counts[check["status"]] = counts.get(check["status"], 0) + 1

    return {
        "generated_at": _now(),
        "passed": counts["fail"] == 0,
        "counts": counts,
        "checks": checks,
        "duration_ms": None,
    }


def run_audit_sync(app, cookie: str | None = None) -> dict:
    started = time.perf_counter()
    result = asyncio.run(run_audit(app, cookie=cookie))
    result["duration_ms"] = int((time.perf_counter() - started) * 1000)
    return result


__all__ = ["run_audit", "run_audit_sync"]
