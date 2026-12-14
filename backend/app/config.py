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


def _load_env_file() -> None:
    """Read `.env` from the repository root (or backend/) without any dependency.

    Real environment variables always win, so a host that injects values (Render, CI)
    overrides whatever the file says.
    """
    for candidate in (REPO_ROOT / ".env", BASE_DIR / ".env"):
        try:
            lines = candidate.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            name = name.strip()
            if name.startswith("export "):
                name = name[7:].strip()
            if not name or not name.isupper() or not name.replace("_", "").isalnum():
                continue
            os.environ.setdefault(name, value.strip().strip('"').strip("'"))


_load_env_file()


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


class Settings:
    app_name: str = "CHAINTRACE"
    tagline: str = "Explainable supply-chain risk intelligence"
    version: str = "1.2.4"

    # --- storage -----------------------------------------------------------
    database_url: str = (
        os.getenv("CHAINTRACE_DATABASE_URL")
        or f"sqlite:///{(BASE_DIR / 'chaintrace.db').as_posix()}"
    )

    # --- input limits (untrusted input is bounded everywhere) --------------
    max_upload_bytes: int = _int("CHAINTRACE_MAX_UPLOAD_BYTES", 50_000_000)   # 50 MB
    max_text_chars: int = _int("CHAINTRACE_MAX_TEXT_CHARS", 16_000_000)
    max_components: int = _int("CHAINTRACE_MAX_COMPONENTS", 6000)
    max_findings: int = _int("CHAINTRACE_MAX_FINDINGS", 2000)

    # --- project archives (.zip of a repository) ---------------------------
    archive_max_members: int = _int("CHAINTRACE_ARCHIVE_MAX_MEMBERS", 20_000)
    archive_max_uncompressed: int = _int("CHAINTRACE_ARCHIVE_MAX_UNCOMPRESSED", 400_000_000)  # 400 MB
    archive_manifest_bytes: int = _int("CHAINTRACE_ARCHIVE_MANIFEST_BYTES", 8_000_000)        # 8 MB per manifest
    archive_max_manifests: int = _int("CHAINTRACE_ARCHIVE_MAX_MANIFESTS", 200)
    archive_ratio_limit: int = _int("CHAINTRACE_ARCHIVE_RATIO", 250)  # zip-bomb guard

    # --- advisory data -----------------------------------------------------
    osv_base_url: str = os.getenv("CHAINTRACE_OSV_URL", "https://api.osv.dev/v1")
    osv_timeout_seconds: float = float(os.getenv("CHAINTRACE_OSV_TIMEOUT", "15"))
    cache_ttl_hours: int = _int("CHAINTRACE_CACHE_TTL_HOURS", 24)
    advisory_batch_size: int = 120
    advisory_detail_limit: int = _int("CHAINTRACE_ADVISORY_DETAIL_LIMIT", 700)

    # --- abuse control -----------------------------------------------------
    scans_per_minute: int = _int("CHAINTRACE_SCANS_PER_MINUTE", 12)
    scans_per_hour: int = _int("CHAINTRACE_SCANS_PER_HOUR", 120)
    # Outer ceiling per address, because many visitors can share one NAT/CGNAT address.
    scans_per_ip_minute: int = _int("CHAINTRACE_SCANS_PER_IP_MINUTE", 40)
    scans_per_ip_hour: int = _int("CHAINTRACE_SCANS_PER_IP_HOUR", 600)
    scan_concurrency: int = _int("CHAINTRACE_SCAN_CONCURRENCY", 3)
    trust_proxy_headers: bool = os.getenv("CHAINTRACE_TRUST_PROXY", "1") == "1"

    # --- owner-only admin panel -------------------------------------------
    # Either a plain key (hashed in memory at startup) or a pre-hashed scrypt string.
    admin_user: str = os.getenv("CHAINTRACE_ADMIN_USER", "rana")
    admin_totp_secret: str = os.getenv("CHAINTRACE_ADMIN_TOTP_SECRET", "").strip()
    security_contact: str = os.getenv(
        "CHAINTRACE_SECURITY_CONTACT",
        "https://github.com/YOUR-USERNAME/chaintrace/security/advisories/new",
    )
    admin_key: str = os.getenv("CHAINTRACE_ADMIN_KEY", "")
    admin_key_hash: str = os.getenv("CHAINTRACE_ADMIN_KEY_HASH", "")
    admin_secret: str = os.getenv("CHAINTRACE_ADMIN_SECRET", "")
    # Per-install random key that signs the session cookie. Created on first use, so a
    # cookie from one copy (or another machine) does not unlock this one.
    session_secret_file: str = os.getenv("CHAINTRACE_SESSION_FILE", str(REPO_ROOT / ".admin-session"))
    admin_session_seconds: int = _int("CHAINTRACE_ADMIN_SESSION_HOURS", 8) * 3600
    # Optional allowlist: "1.2.3.4,5.6.7.8". Empty means any IP that has the credentials.
    admin_ips: str = os.getenv("CHAINTRACE_ADMIN_IPS", "")
    # Only the newest login stays valid; a second login signs the first device out.
    admin_single_session: bool = os.getenv("CHAINTRACE_ADMIN_SINGLE_SESSION", "1") == "1"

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
