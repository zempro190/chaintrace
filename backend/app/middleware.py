"""HTTP hardening applied to every response."""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from .config import settings

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        headers = response.headers
        headers["Content-Security-Policy"] = CSP
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "DENY"
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        headers["Cross-Origin-Opener-Policy"] = "same-origin"
        headers["Cross-Origin-Resource-Policy"] = "same-origin"
        headers["X-Permitted-Cross-Domain-Policies"] = "none"
        headers["Server"] = f"{settings.app_name}/{settings.version}"
        if request.url.path == "/admin" or request.url.path.startswith("/api/admin"):
            headers["X-Robots-Tag"] = "noindex, nofollow"
        if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            headers["Content-Security-Policy"] = CSP + "; upgrade-insecure-requests"
        return response


ADMIN_BODY_BYTES = 256 * 1024
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized requests before a parser ever touches them.

    JSON endpoints (the console) do not need the 50 MB that a dependency archive does, so
    they get their own much smaller ceiling.
    """

    def __init__(self, app, max_bytes: int) -> None:
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next):
        limit = self.max_bytes
        if request.url.path.startswith("/api/admin"):
            limit = min(limit, ADMIN_BODY_BYTES)
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > limit:
            return JSONResponse(
                status_code=413,
                content={"detail": f"Request body exceeds the {limit // 1000} KB limit."},
            )
        return await call_next(request)


class SameOriginMiddleware(BaseHTTPMiddleware):
    """Reject cross-site writes even if a browser ever forgets `SameSite=Strict`.

    The custom `X-ChainTrace-Admin` header is the primary CSRF control; this is the second
    lock. Requests without an `Origin` header (curl, scripts) are allowed, because they are
    not driven by a browser cookie jar.
    """

    async def dispatch(self, request: Request, call_next):
        if request.method in UNSAFE and request.url.path.startswith("/api/admin"):
            origin = request.headers.get("origin")
            if origin and origin != "null":
                host = request.headers.get("host", "")
                if not origin.rstrip("/").endswith(host):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Cross-origin admin request refused."},
                    )
            elif origin == "null":
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Cross-origin admin request refused."},
                )
        return await call_next(request)
