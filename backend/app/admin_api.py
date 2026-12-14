"""Owner-only admin API.

Every route below `/api/admin` is guarded by :func:`admin_auth.require_admin`, which needs
a valid signed cookie and the custom `X-ChainTrace-Admin` header for writes. The panel is
not linked from the public navigation and its pages are marked `noindex`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import logging

log = logging.getLogger("chaintrace")

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response
from sqlalchemy import func, select

from . import admin_auth, totp, curated, selfaudit
from .config import settings
from .db import SessionLocal
from .models import AdvisoryCache, Component, CustomAdvisory, Finding, Scan

router = APIRouter(prefix="/api/admin", tags=["admin"])

SESSION_PREVIEW = 6


def _iso(value: datetime | None) -> str | None:
    return value.replace(tzinfo=timezone.utc).isoformat()[:19] if value else None


def _scan_brief(scan: Scan, findings: int, components: int) -> dict:
    return {
        "id": scan.id,
        "project_name": scan.project_name,
        "filename": scan.filename,
        "kind": scan.kind,
        "ecosystem": scan.ecosystem,
        "session": (scan.session_id or "")[:SESSION_PREVIEW],
        "is_demo": bool(scan.is_demo),
        "risk_score": scan.risk_score,
        "severity_counts": scan.severity_counts or {},
        "finding_count": findings,
        "component_count": components,
        "created_at": _iso(scan.created_at),
        "duration_ms": scan.duration_ms,
        "data_source": scan.data_source,
    }


# ---------------------------------------------------------------------------
# session
# ---------------------------------------------------------------------------


@router.get("/session")
def session_state(request: Request) -> dict:
    enabled = admin_auth.admin_enabled()
    payload = admin_auth.read_token(request.cookies.get(admin_auth.COOKIE_NAME)) if enabled else None
    state = admin_auth.throttle_state(f"admin:{_client(request)}")
    return {
        "enabled": enabled,
        "user": settings.admin_user,
        "username_required": True,
        "ip_allowed": admin_auth.ip_allowed(_client(request)),
        "allowlist_size": len(admin_auth.allowed_ips()),
        "single_session": settings.admin_single_session,
        "totp_required": totp.is_enabled(),
        "authenticated": payload is not None,
        "expires_at": (
            datetime.fromtimestamp(payload["exp"], tz=timezone.utc).isoformat()[:19] if payload else None
        ),
        "attempts_left": max(0, 5 - state.failures),
        "locked_for": state.locked_for,
        "session_hours": settings.admin_session_seconds // 3600,
    }


def _client(request: Request) -> str:
    from .ratelimit import client_key

    return client_key(request)


@router.post("/login")
def login(request: Request, response: Response, payload: dict = Body(...)) -> dict:
    if not admin_auth.admin_enabled():
        raise HTTPException(status_code=503, detail="Admin panel is not configured on this server.")
    if not admin_auth.ip_allowed(_client(request)):
        raise HTTPException(status_code=403, detail="This address is not allowed to use the console.")

    key_id = admin_auth.guard_login(request)
    username = str(payload.get("username") or payload.get("user") or "").strip()[:64]
    provided = str(payload.get("key") or payload.get("password") or "")[:256]
    second = totp.load_secret()
    code_ok = True
    if second:
        code_ok = totp.verify(second, str(payload.get("code") or payload.get("totp") or "").strip()[:16])
    if not admin_auth.credentials_match(username, provided) or not code_ok:
        admin_auth.record_failure(key_id)
        log.info(
            "admin login rejected from %s (user=%r, code %s)",
            admin_auth.client_key(request),
            username or "-",
            "ok" if code_ok else "bad",
        )
        state = admin_auth.throttle_state(key_id)
        detail = "Wrong username, password or code."
        if state.locked_for:
            detail = f"Too many attempts. Locked for {state.locked_for // 60 + 1} more minute(s)."
        raise HTTPException(status_code=401, detail=detail)

    admin_auth.clear_failures(key_id)
    token = admin_auth.issue_token()
    admin_auth.set_session_cookie(response, request, token)
    return {
        "authenticated": True,
        "user": settings.admin_user,
        "expires_in": settings.admin_session_seconds,
        "single_session": settings.admin_single_session,
    }


# ---------------------------------------------------------------------------
# two-step verification (TOTP)
# ---------------------------------------------------------------------------

_PENDING_TOTP: dict[str, str] = {}


@router.get("/totp")
def totp_state(_: dict = Depends(admin_auth.require_admin)) -> dict:
    return {
        "enabled": totp.is_enabled(),
        "account": settings.admin_user,
        "issuer": "CHAINTRACE",
        "digits": totp.DIGITS,
        "period": totp.STEP_SECONDS,
        "pending": bool(_PENDING_TOTP),
    }


@router.post("/totp/enroll")
def totp_enroll(_: dict = Depends(admin_auth.require_admin)) -> dict:
    """Generate a secret but do not activate it until the owner proves a code works."""
    secret = totp.generate_secret()
    _PENDING_TOTP["secret"] = secret
    return {
        "secret": secret,
        "uri": totp.provisioning_uri(secret, settings.admin_user),
        "account": settings.admin_user,
        "issuer": "CHAINTRACE",
        "digits": totp.DIGITS,
        "period": totp.STEP_SECONDS,
    }


@router.post("/totp/confirm")
def totp_confirm(payload: dict = Body(...), _: dict = Depends(admin_auth.require_admin)) -> dict:
    secret = _PENDING_TOTP.get("secret")
    if not secret:
        raise HTTPException(status_code=400, detail="Start the setup first.")
    if not totp.verify(secret, str(payload.get("code") or "")):
        raise HTTPException(status_code=401, detail="That code is not valid. Check the phone clock and retry.")
    path = totp.save_secret(secret)
    _PENDING_TOTP.clear()
    return {"enabled": True, "stored_in": str(path.name)}


@router.post("/totp/cancel")
def totp_cancel(_: dict = Depends(admin_auth.require_admin)) -> dict:
    _PENDING_TOTP.clear()
    return {"pending": False}


@router.post("/totp/disable")
def totp_disable(payload: dict = Body(default={}), _: dict = Depends(admin_auth.require_admin)) -> dict:
    """Turning it off needs a current code, so a stolen session alone cannot weaken the login."""
    secret = totp.load_secret()
    if secret and not totp.verify(secret, str(payload.get("code") or "")):
        raise HTTPException(status_code=401, detail="Enter the current 6-digit code to turn 2FA off.")
    _PENDING_TOTP.clear()
    totp.clear_secret()
    return {"enabled": False}


@router.post("/logout")
def logout(response: Response) -> dict:
    admin_auth.clear_session_cookie(response)
    admin_auth.clear_sessions()
    return {"authenticated": False}


# ---------------------------------------------------------------------------
# overview
# ---------------------------------------------------------------------------


@router.get("/overview")
def overview(_: dict = Depends(admin_auth.require_admin)) -> dict:
    db = SessionLocal()
    try:
        scans = list(db.scalars(select(Scan).order_by(Scan.created_at.desc())))
        findings_total = db.scalar(select(func.count()).select_from(Finding)) or 0
        components_total = db.scalar(select(func.count()).select_from(Component)) or 0
        advisory_cache = db.scalar(select(func.count()).select_from(AdvisoryCache)) or 0
        curated_rows = list(db.scalars(select(CustomAdvisory).order_by(CustomAdvisory.created_at.desc())))

        per_scan_findings: dict[str, int] = {
            scan_id: count
            for scan_id, count in db.execute(
                select(Finding.scan_id, func.count()).group_by(Finding.scan_id)
            ).all()
        }
        per_scan_components: dict[str, int] = {
            scan_id: count
            for scan_id, count in db.execute(
                select(Component.scan_id, func.count()).group_by(Component.scan_id)
            ).all()
        }

        sessions = {scan.session_id for scan in scans if scan.session_id}
        week_ago = datetime.now(timezone.utc) - timedelta(days=7)
        recent = [scan for scan in scans if scan.created_at and scan.created_at.replace(tzinfo=timezone.utc) >= week_ago]

        timeline: dict[str, int] = {}
        for scan in recent:
            day = scan.created_at.strftime("%Y-%m-%d") if scan.created_at else "unknown"
            timeline[day] = timeline.get(day, 0) + 1

        worst = sorted(scans, key=lambda scan: scan.risk_score or 0, reverse=True)[:5]

        return {
            "counts": {
                "scans": len(scans),
                "findings": findings_total,
                "components": components_total,
                "sessions": len(sessions),
                "cached_advisories": advisory_cache,
                "curated_advisories": len(curated_rows),
                "active_curated": sum(1 for row in curated_rows if row.active),
                "scans_last_7_days": len(recent),
            },
            "timeline": dict(sorted(timeline.items())),
            "worst_scans": [_scan_brief(scan, per_scan_findings.get(scan.id, 0), per_scan_components.get(scan.id, 0)) for scan in worst],
            "curated": [curated.serialise(row) for row in curated_rows[:6]],
            "environment": {
                "version": settings.version,
                "admin_enabled": admin_auth.admin_enabled(),
                "session_hours": settings.admin_session_seconds // 3600,
                "advisory_source": settings.osv_base_url,
                "cache_ttl_hours": settings.cache_ttl_hours,
            },
        }
    finally:
        db.close()


@router.get("/scans")
def all_scans(_: dict = Depends(admin_auth.require_admin), limit: int = 200) -> dict:
    limit = max(1, min(limit, 1000))
    db = SessionLocal()
    try:
        scans = list(db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(limit)))
        per_scan_findings = {
            scan_id: count
            for scan_id, count in db.execute(select(Finding.scan_id, func.count()).group_by(Finding.scan_id)).all()
        }
        per_scan_components = {
            scan_id: count
            for scan_id, count in db.execute(select(Component.scan_id, func.count()).group_by(Component.scan_id)).all()
        }
        return {
            "total": db.scalar(select(func.count()).select_from(Scan)) or 0,
            "scans": [
                _scan_brief(scan, per_scan_findings.get(scan.id, 0), per_scan_components.get(scan.id, 0))
                for scan in scans
            ],
        }
    finally:
        db.close()


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: str, _: dict = Depends(admin_auth.require_admin)) -> dict:
    db = SessionLocal()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        db.delete(scan)
        db.commit()
        return {"deleted": scan_id}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# curated advisories
# ---------------------------------------------------------------------------


@router.get("/advisories")
def list_advisories(_: dict = Depends(admin_auth.require_admin)) -> dict:
    db = SessionLocal()
    try:
        rows = list(db.scalars(select(CustomAdvisory).order_by(CustomAdvisory.created_at.desc())))
        return {"total": len(rows), "advisories": [curated.serialise(row) for row in rows]}
    finally:
        db.close()


def _conflict(db, advisory_id: str, excluding: int | None = None) -> bool:
    row = db.scalar(select(CustomAdvisory).where(CustomAdvisory.advisory_id == advisory_id))
    return row is not None and row.id != excluding


@router.post("/advisories", status_code=201)
def create_advisory(payload: dict = Body(...), _: dict = Depends(admin_auth.require_admin)) -> dict:
    clean, errors = curated.validate(payload)
    if errors:
        raise HTTPException(status_code=422, detail=" ".join(errors))
    db = SessionLocal()
    try:
        advisory_id = clean["advisory_id"] or curated.next_id(db)
        if _conflict(db, advisory_id):
            raise HTTPException(status_code=409, detail=f"{advisory_id} already exists.")
        row = CustomAdvisory(advisory_id=advisory_id, **{k: v for k, v in clean.items() if k != "advisory_id"})
        db.add(row)
        db.commit()
        db.refresh(row)
        return {"advisory": curated.serialise(row)}
    finally:
        db.close()


@router.put("/advisories/{advisory_id}")
def update_advisory(
    advisory_id: str, payload: dict = Body(...), _: dict = Depends(admin_auth.require_admin)
) -> dict:
    db = SessionLocal()
    try:
        row = db.scalar(select(CustomAdvisory).where(CustomAdvisory.advisory_id == advisory_id))
        if row is None:
            raise HTTPException(status_code=404, detail="Advisory not found.")
        merged = {
            "advisory_id": row.advisory_id,
            "package": payload.get("package", row.package),
            "ecosystem": payload.get("ecosystem", row.ecosystem),
            "affected": payload.get("affected", row.affected),
            "fixed_version": payload.get("fixed_version", row.fixed_version),
            "severity": payload.get("severity", row.severity),
            "cvss_score": payload.get("cvss_score", row.cvss_score),
            "summary": payload.get("summary", row.summary),
            "details": payload.get("details", row.details),
            "url": payload.get("url", row.url),
            "aliases": payload.get("aliases", row.aliases),
            "active": payload.get("active", row.active),
        }
        clean, errors = curated.validate(merged)
        if errors:
            raise HTTPException(status_code=422, detail=" ".join(errors))
        for key, value in clean.items():
            if key != "advisory_id":
                setattr(row, key, value)
        row.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(row)
        return {"advisory": curated.serialise(row)}
    finally:
        db.close()


@router.delete("/advisories/{advisory_id}")
def delete_advisory(advisory_id: str, _: dict = Depends(admin_auth.require_admin)) -> dict:
    db = SessionLocal()
    try:
        row = db.scalar(select(CustomAdvisory).where(CustomAdvisory.advisory_id == advisory_id))
        if row is None:
            raise HTTPException(status_code=404, detail="Advisory not found.")
        db.delete(row)
        db.commit()
        return {"deleted": advisory_id}
    finally:
        db.close()


@router.post("/advisories/import")
def import_advisories(payload: dict = Body(...), _: dict = Depends(admin_auth.require_admin)) -> dict:
    items = payload.get("advisories")
    if not isinstance(items, list):
        raise HTTPException(status_code=422, detail="`advisories` must be a list.")
    if len(items) > 200:
        raise HTTPException(status_code=422, detail="Import at most 200 advisories at a time.")
    created, skipped, errors = 0, 0, []
    db = SessionLocal()
    try:
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                errors.append(f"item {index}: not an object")
                continue
            clean, problems = curated.validate(item)
            if problems:
                errors.append(f"item {index}: {' '.join(problems)}")
                continue
            advisory_id = clean["advisory_id"] or curated.next_id(db)
            if _conflict(db, advisory_id):
                skipped += 1
                continue
            db.add(CustomAdvisory(advisory_id=advisory_id, **{k: v for k, v in clean.items() if k != "advisory_id"}))
            created += 1
        db.commit()
        total = db.scalar(select(func.count()).select_from(CustomAdvisory)) or 0
        return {"created": created, "skipped": skipped, "errors": errors[:10], "total": total}
    finally:
        db.close()


@router.get("/advisories/export")
def export_advisories(_: dict = Depends(admin_auth.require_admin)) -> dict:
    db = SessionLocal()
    try:
        rows = list(db.scalars(select(CustomAdvisory).order_by(CustomAdvisory.created_at)))
        return {
            "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "advisories": [curated.serialise(row) for row in rows],
        }
    finally:
        db.close()


# ---------------------------------------------------------------------------
# security audit + settings
# ---------------------------------------------------------------------------


@router.get("/audit")
async def audit(request: Request, _: dict = Depends(admin_auth.require_admin)) -> dict:
    cookie = request.cookies.get(admin_auth.COOKIE_NAME)
    return await selfaudit.run_audit(request.app, cookie=cookie)


@router.get("/settings")
def settings_view(_: dict = Depends(admin_auth.require_admin)) -> dict:
    return {
        "version": settings.version,
        "app_name": settings.app_name,
        "limits": {
            "max_upload_bytes": settings.max_upload_bytes,
            "max_text_chars": settings.max_text_chars,
            "max_components": settings.max_components,
            "max_findings": settings.max_findings,
            "advisory_detail_limit": settings.advisory_detail_limit,
            "archive_max_members": settings.archive_max_members,
            "archive_max_manifests": settings.archive_max_manifests,
            "archive_max_uncompressed": settings.archive_max_uncompressed,
            "scans_per_minute": settings.scans_per_minute,
            "scans_per_hour": settings.scans_per_hour,
            "scan_concurrency": settings.scan_concurrency,
        },
        "security": {
            "admin_enabled": admin_auth.admin_enabled(),
            "admin_user": settings.admin_user,
            "single_session": settings.admin_single_session,
            "totp_enabled": totp.is_enabled(),
            "totp_digits": totp.DIGITS,
            "totp_period": totp.STEP_SECONDS,
            "ip_allowlist": len(admin_auth.allowed_ips()),
            "session_hours": settings.admin_session_seconds // 3600,
            "cookie": admin_auth.cookie_flags_preview(),
            "admin_header": admin_auth.ADMIN_HEADER,
            "key_storage": "scrypt hash in environment" if settings.admin_key_hash else "plain key hashed at startup",
        },
        "data": {
            "advisory_source": settings.osv_base_url,
            "cache_ttl_hours": settings.cache_ttl_hours,
            "database": settings.database_url.split("///")[0],
            "snapshot_present": (settings.frontend_dist.parents[1] / "backend" / "data" / "osv_snapshot.json").exists(),
        },
    }
