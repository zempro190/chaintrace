"""CHAINTRACE application entry point.

One process serves the API and the built frontend, which keeps the demo to a
single URL: no CORS preflights, no separate cold start, nothing to misconfigure.
"""

from __future__ import annotations

import logging
import secrets
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .admin_api import router as admin_router
from . import api
from .api import router
from .config import settings
from .db import init_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s :: %(message)s")
logger = logging.getLogger("chaintrace")

API_HELP = {
    "app": settings.app_name,
    "version": settings.version,
    "message": "Frontend build not found. Run `npm run build` inside frontend/, or use the Vite dev server.",
    "api": "/api/health",
    "docs": "/api/docs",
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    logger.info("%s %s ready", settings.app_name, settings.version)

    def seed() -> None:
        try:
            from .demo import seed_demo_scans

            seed_demo_scans()
        except Exception as exc:  # demo data must never break boot
            logger.warning("demo seeding skipped: %s", exc)

    threading.Thread(target=seed, name="demo-seed", daemon=True).start()
    yield


app = FastAPI(
    title=f"{settings.app_name} API",
    version=settings.version,
    description=settings.tagline,
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)


@app.exception_handler(Exception)
async def unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
    """Never hand a stack trace to the browser; log it with a reference the user can quote."""
    ref = secrets.token_hex(4)
    logger.exception("unhandled %s ref=%s path=%s", type(exc).__name__, ref, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal error on the server.", "ref": ref})



# Middleware is applied inside-out: size guard runs first, then headers wrap it.
from .middleware import (  # noqa: E402
    BodySizeLimitMiddleware,
    SameOriginMiddleware,
    SecurityHeadersMiddleware,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(SameOriginMiddleware)
app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_upload_bytes + 1024 * 1024)
app.include_router(router)
app.include_router(admin_router)


@app.get("/.well-known/security.txt", include_in_schema=False, response_class=PlainTextResponse)
def root_security_txt() -> str:
    """RFC 9116 lives at the root, not under /api."""
    return api.security_txt()

DIST = Path(settings.frontend_dist)


def _dist_ready() -> bool:
    return settings.serve_frontend and (DIST / "index.html").exists()


if _dist_ready():
    assets = DIST / "assets"
    if assets.exists():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="assets")


@app.get("/{full_path:path}", include_in_schema=False)
def spa(full_path: str):
    if full_path.startswith("api/"):
        return JSONResponse(status_code=404, content={"detail": "Not found."})

    if _dist_ready():
        candidate = (DIST / full_path).resolve()
        try:
            candidate.relative_to(DIST.resolve())
        except ValueError:
            candidate = DIST / "index.html"
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(DIST / "index.html")

    return JSONResponse(content=API_HELP)
