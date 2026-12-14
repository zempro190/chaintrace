"""HTTP API.

Input handling rules:
* the raw body is capped before decoding;
* NUL bytes mean "this is not a text manifest" and are rejected early;
* a scan id in the URL is checked against the caller's session on every read.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from . import selfguard
from .config import REPO_ROOT, settings
from .db import SessionLocal, get_db
from .parsers import ParseError
from .ratelimit import check_scan_rate, scan_slot
from .report import render_report
from .sbom import validate_sbom
from .services import (
    delete_scan,
    export_sbom,
    get_scan,
    list_scans,
    overview,
    run_scan,
    serialise_scan,
    simulate_upgrade,
)

router = APIRouter(prefix="/api")
_SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")


def clean_filename(name: str, fallback: str = "upload.txt") -> str:
    """Keep one safe basename: no directories, no control characters, bounded length."""
    bad = set(chr(13) + chr(10) + chr(9) + '"<>|')
    base = (name or "").replace(chr(92), "/").split("/")[-1]
    base = "".join(ch for ch in base if ch.isprintable() and ch not in bad).strip().strip(".")
    if not base:
        return fallback
    if len(base) > 120:
        stem, dot, ext = base.rpartition(".")
        base = (stem[:110] + "." + ext[:9]) if dot and len(ext) <= 9 else base[:120]
    return base


def session_id(x_chaintrace_session: str = Header(default="")) -> str:
    cleaned = (x_chaintrace_session or "").strip()
    if not _SESSION_RE.match(cleaned):
        return "anonymous"
    return cleaned


SUPPORTED_INPUTS = [
    {
        "kind": "npm-lockfile",
        "files": ["package-lock.json", "npm-shrinkwrap.json"],
        "ecosystem": "npm",
        "note": "Best evidence: exact installed versions plus the full transitive tree.",
    },
    {
        "kind": "pip-requirements",
        "files": ["requirements.txt"],
        "ecosystem": "PyPI",
        "note": "Pinned versions give exact matches; ranges are labelled as lower confidence.",
    },
    {
        "kind": "npm-manifest",
        "files": ["package.json"],
        "ecosystem": "npm",
        "note": "Ranges only. Add the lockfile for exact versions.",
    },
    {
        "kind": "project-archive",
        "files": [".zip"],
        "ecosystem": "mixed",
        "note": "Every supported manifest inside the archive is parsed and merged into one graph.",
    },
]


@router.get("/.well-known/security.txt", include_in_schema=False, response_class=PlainTextResponse)
def security_txt() -> str:
    """RFC 9116 contact point for anyone who wants to report a problem."""
    from .config import settings as cfg

    expires = (datetime.now(timezone.utc) + timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
    homepage = cfg.security_contact.split("/security/")[0]
    if not homepage.startswith("http"):
        homepage = "https://github.com/YOUR-USERNAME/chaintrace"
    return (
        f"Contact: {cfg.security_contact}\n"
        f"Expires: {expires}\n"
        "Preferred-Languages: en, hi\n"
        f"Canonical: {homepage}\n"
        "Policy: https://github.com/YOUR-USERNAME/chaintrace/blob/main/docs/SECURITY.md\n"
    )

@router.get("/health")
def health() -> dict:
    return {"status": "ok", "app": settings.app_name, "version": settings.version}


@router.get("/meta")
def meta() -> dict:
    return {
        "app": settings.app_name,
        "tagline": settings.tagline,
        "version": settings.version,
        "inputs": SUPPORTED_INPUTS,
        "limits": {
            "max_upload_bytes": settings.max_upload_bytes,
            "max_components": settings.max_components,
            "scans_per_minute": settings.scans_per_minute,
            "scans_per_hour": settings.scans_per_hour,
            "archive_max_manifests": settings.archive_max_manifests,
            "archive_max_uncompressed": settings.archive_max_uncompressed,
        },
        "data_source": {
            "name": "OSV",
            "url": "https://osv.dev",
            "cache_ttl_hours": settings.cache_ttl_hours,
            "offline_snapshot": (REPO_ROOT / "backend" / "data" / "osv_snapshot.json").exists(),
        },
        "disclaimer": "A clean scan is evidence, not proof. CHAINTRACE reports what these sources show at scan time.",
    }


# ---------------------------------------------------------------------------
# scans
# ---------------------------------------------------------------------------

async def _read_scan_request(request: Request) -> tuple[str, str, str | None, bytes | None]:
    content_type = (request.headers.get("content-type") or "").lower()
    filename = ""
    project_name: str | None = None
    text = ""
    archive: bytes | None = None

    if "multipart/form-data" in content_type:
        form = await request.form()
        project_name = str(form.get("project_name") or "") or None
        raw_content = form.get("content")
        upload = form.get("file")
        if upload is not None and hasattr(upload, "read"):
            filename = clean_filename(getattr(upload, "filename", "") or "", "upload.txt")
            data: bytes = await upload.read(settings.max_upload_bytes + 1)
            if len(data) > settings.max_upload_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=(
                        "File is larger than the supported limit "
                        f"({settings.max_upload_bytes // 1_000_000} MB)."
                    ),
                )
            if filename.lower().endswith(".zip") or data[:4] == b"PK":
                archive = data
            else:
                text = _decode(data)
        elif isinstance(raw_content, str) and raw_content.strip():
            filename = clean_filename(str(form.get("filename") or ""), "pasted.txt")
            text = raw_content[: settings.max_text_chars]
        else:
            raise HTTPException(status_code=400, detail="Attach a file or paste manifest contents.")
    else:
        try:
            body = await request.body()
        except Exception as exc:  # pragma: no cover - starlette internals
            raise HTTPException(status_code=400, detail="Could not read request body.") from exc
        if len(body) > settings.max_text_chars + 4096:
            raise HTTPException(status_code=413, detail="Request body is too large.")
        try:
            payload = json.loads(body or b"{}")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Expected JSON body or multipart form.") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Expected a JSON object.")
        filename = str(payload.get("filename") or "")[:200]
        project_name = str(payload.get("project_name") or "")[:120] or None
        raw = payload.get("content")
        if not isinstance(raw, str) or not raw.strip():
            raise HTTPException(status_code=400, detail="`content` must be a non-empty string.")
        text = raw[: settings.max_text_chars]

    if archive is None and not text.strip():
        raise HTTPException(status_code=400, detail="Input is empty.")
    return filename, text, project_name, archive


def _decode(data: bytes) -> str:
    if b"\x00" in data:
        raise HTTPException(status_code=415, detail="This looks like a binary file. Upload a text manifest.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=415, detail="File is not valid UTF-8 text.") from exc


@router.post("/scans", status_code=201)
async def create_scan(request: Request, session: str = Depends(session_id)):
    check_scan_rate(request, session)
    filename, text, project_name, archive = await _read_scan_request(request)

    def work() -> dict:
        with scan_slot():
            db = SessionLocal()
            try:
                scan = run_scan(
                    db,
                    session_id=session,
                    filename=filename or "pasted.txt",
                    text=text,
                    project_name=project_name,
                    archive=archive,
                )
                return serialise_scan(db, scan)
            finally:
                db.close()

    try:
        return await run_in_threadpool(work)
    except ParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        raise HTTPException(status_code=500, detail=f"Scan failed: {type(exc).__name__}") from exc


@router.get("/scans")
def scans_index(session: str = Depends(session_id), db: Session = Depends(get_db)) -> dict:
    return {"scans": list_scans(db, session)}


@router.get("/scans/{scan_id}")
def scan_detail(scan_id: str, session: str = Depends(session_id), db: Session = Depends(get_db)) -> dict:
    scan = get_scan(db, scan_id, session)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return serialise_scan(db, scan)


@router.delete("/scans/{scan_id}", status_code=204)
def scan_delete(scan_id: str, session: str = Depends(session_id), db: Session = Depends(get_db)) -> Response:
    if not delete_scan(db, scan_id, session):
        raise HTTPException(status_code=404, detail="Scan not found or read-only demo scan.")
    return Response(status_code=204)


@router.post("/scans/{scan_id}/what-if")
def what_if(scan_id: str, payload: dict, session: str = Depends(session_id), db: Session = Depends(get_db)) -> dict:
    scan = get_scan(db, scan_id, session)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    key = str(payload.get("component_key") or "")
    version = str(payload.get("version") or "").strip()[:40]
    if not key or not version:
        raise HTTPException(status_code=400, detail="component_key and version are required.")
    if not re.match(r"^[0-9][0-9A-Za-z.\-+]*$", version):
        raise HTTPException(status_code=400, detail="Version must start with a number.")
    try:
        return simulate_upgrade(db, scan, key, version)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# exports
# ---------------------------------------------------------------------------

@router.get("/scans/{scan_id}/sbom")
def sbom_export(scan_id: str, session: str = Depends(session_id), db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id, session)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    bom = export_sbom(db, scan)
    problems = validate_sbom(bom)
    response = JSONResponse(content=bom)
    response.headers["Content-Disposition"] = f'attachment; filename="chaintrace-{scan.id[:8]}-sbom.cdx.json"'
    response.headers["X-SBOM-Valid"] = "true" if not problems else "false"
    return response


@router.get("/scans/{scan_id}/report.json")
def report_json(scan_id: str, session: str = Depends(session_id), db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id, session)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    payload = serialise_scan(db, scan, include_graph=False)
    response = JSONResponse(content=payload)
    response.headers["Content-Disposition"] = f'attachment; filename="chaintrace-{scan.id[:8]}-report.json"'
    return response


@router.get("/scans/{scan_id}/report.html", response_class=HTMLResponse)
def report_html(scan_id: str, session: str = Depends(session_id), db: Session = Depends(get_db)):
    scan = get_scan(db, scan_id, session)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return HTMLResponse(content=render_report(serialise_scan(db, scan, include_graph=False)))


# ---------------------------------------------------------------------------
# dashboard, self-guard, samples
# ---------------------------------------------------------------------------

@router.get("/overview")
def dashboard_overview(session: str = Depends(session_id), db: Session = Depends(get_db)) -> dict:
    return overview(db, session)


@router.get("/selfguard")
def self_guard(refresh: bool = False, db: Session = Depends(get_db)) -> dict:
    if refresh:
        return selfguard.run_self_check(db)
    cached = selfguard.latest_self_check(db)
    if cached is not None:
        return cached
    return selfguard.run_self_check(db)


def _sample_dir() -> Path:
    return REPO_ROOT / "sample-projects"


@router.get("/samples")
def samples() -> dict:
    """Harmless fixtures, served so a visitor can try the product in one click."""
    root = _sample_dir()
    items = []
    if root.exists():
        for folder in sorted(path for path in root.iterdir() if path.is_dir()):
            meta_file = folder / "sample.json"
            if not meta_file.exists():
                continue
            try:
                info = json.loads(meta_file.read_text(encoding="utf-8"))
            except ValueError:
                continue
            target = folder / str(info.get("filename", ""))
            if not target.exists():
                continue
            content = target.read_text(encoding="utf-8", errors="ignore")
            items.append(
                {
                    "id": folder.name,
                    "name": info.get("name", folder.name),
                    "description": info.get("description", ""),
                    "ecosystem": info.get("ecosystem", ""),
                    "filename": target.name,
                    "content": content[: settings.max_text_chars],
                    "highlights": info.get("highlights", []),
                }
            )
    return {"samples": items}
