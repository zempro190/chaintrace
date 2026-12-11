"""Central configuration for CHAINTRACE.

Everything is environment driven so the same image runs locally and on a host.
No secret ever has a default that looks real.
"""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent          # backend/
REPO_ROOT = BASE_DIR.parent                                 # repository root
DATA_DIR = BASE_DIR / "data"


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


class Settings:
    app_name: str = "CHAINTRACE"
    tagline: str = "Explainable supply-chain risk intelligence"
    version: str = "1.0.0"

    # --- storage -----------------------------------------------------------
    database_url: str = (
        os.getenv("CHAINTRACE_DATABASE_URL")
        or f"sqlite:///{(BASE_DIR / 'chaintrace.db').as_posix()}"
    )

    # --- input limits (untrusted input is bounded everywhere) --------------
    max_upload_bytes: int = _int("CHAINTRACE_MAX_UPLOAD_BYTES", 1_000_000)   # 1 MB
    max_text_chars: int = _int("CHAINTRACE_MAX_TEXT_CHARS", 1_500_000)
    max_components: int = _int("CHAINTRACE_MAX_COMPONENTS", 4000)
    max_findings: int = _int("CHAINTRACE_MAX_FINDINGS", 1500)

    # --- advisory data -----------------------------------------------------
    osv_base_url: str = os.getenv("CHAINTRACE_OSV_URL", "https://api.osv.dev/v1")
    osv_timeout_seconds: float = float(os.getenv("CHAINTRACE_OSV_TIMEOUT", "15"))
    cache_ttl_hours: int = _int("CHAINTRACE_CACHE_TTL_HOURS", 24)
    advisory_batch_size: int = 120
    advisory_detail_limit: int = 220

    # --- abuse control -----------------------------------------------------
    scans_per_minute: int = _int("CHAINTRACE_SCANS_PER_MINUTE", 12)
    scans_per_hour: int = _int("CHAINTRACE_SCANS_PER_HOUR", 120)
    scan_concurrency: int = _int("CHAINTRACE_SCAN_CONCURRENCY", 3)
    trust_proxy_headers: bool = os.getenv("CHAINTRACE_TRUST_PROXY", "1") == "1"

    # --- web ---------------------------------------------------------------
    frontend_dist: Path = Path(os.getenv("CHAINTRACE_FRONTEND_DIST", str(REPO_ROOT / "frontend" / "dist")))
    allowed_session_header: str = "X-ChainTrace-Session"
    serve_frontend: bool = os.getenv("CHAINTRACE_SERVE_FRONTEND", "1") == "1"
    seed_demo: bool = os.getenv("CHAINTRACE_SEED_DEMO", "1") == "1"

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


settings = Settings()
DATA_DIR.mkdir(parents=True, exist_ok=True)
