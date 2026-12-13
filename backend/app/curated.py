"""Owner-curated advisories.

OSV covers what the ecosystem publishes. It cannot know about your internal SDK, the
advisory your vendor only emailed you, or a fix that already shipped in a private build.
Curated advisories fill that gap: the owner adds them from the admin panel and every later
scan merges them with OSV results under the same evidence rules.

They are marked with the ``CT-`` id prefix so a report never confuses a curated claim with
a published one.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .advisories import Hit, LookupMeta
from .models import CustomAdvisory
from .parsers import ParsedComponent
from .versions import compare

ID_PREFIX = "CT-"
_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_CONSTRAINT = re.compile(r"^(>=|<=|>|<|==|=)?\s*v?([0-9][0-9A-Za-z.\-+]*)$")


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalise_ecosystem(value: str | None) -> str:
    raw = (value or "").strip().lower()
    if raw in {"pypi", "pip", "python"}:
        return "PyPI"
    return "npm"


def spec_is_valid(spec: str) -> bool:
    for part in (spec or "").split(","):
        token = part.strip()
        if not token:
            continue
        if token == "*":
            return True
        if not _CONSTRAINT.match(token):
            return False
    return bool((spec or "").strip())


def version_matches(version: str | None, spec: str) -> bool:
    """`*`, `=1.0.0`, `1.0.0`, `<1.2`, `>=1.0,<2.0` — AND of comma-separated constraints."""
    if not (spec or "").strip():
        return False
    if version is None:
        # A curated range is an exact claim; it cannot be asserted against an unknown version.
        return False
    for part in spec.split(","):
        token = part.strip()
        if not token:
            continue
        if token == "*":
            continue
        match = _CONSTRAINT.match(token)
        if not match:
            return False
        operator = match.group(1) or "="
        target = match.group(2)
        relation = compare(version, target)
        if relation is None:
            return False
        if operator in {"=", "=="} and relation != 0:
            return False
        if operator == ">" and relation <= 0:
            return False
        if operator == ">=" and relation < 0:
            return False
        if operator == "<" and relation >= 0:
            return False
        if operator == "<=" and relation > 0:
            return False
    return True


def _same_package(row: CustomAdvisory, component: ParsedComponent) -> bool:
    if normalise_ecosystem(row.ecosystem) != component.ecosystem:
        return False
    left = (row.package or "").strip().lower().replace("_", "-")
    right = (component.name or "").strip().lower().replace("_", "-")
    return left == right


def to_hit(row: CustomAdvisory, component: ParsedComponent) -> Hit:
    severity = (row.severity or "high").lower()
    if severity not in _SEVERITIES:
        severity = "high"
    published = row.created_at.isoformat()[:19] if row.created_at else None
    modified = row.updated_at.isoformat()[:19] if row.updated_at else None
    return Hit(
        advisory_id=row.advisory_id,
        summary=(row.summary or f"Curated advisory for {row.package}")[:300],
        detail_snippet=(row.details or "Added from the admin panel; no public advisory exists.")[:420],
        severity_label=severity,
        cvss_score=row.cvss_score,
        cvss_vector=None,
        aliases=list(row.aliases or []),
        affected_range=row.affected,
        fixed_version=row.fixed_version,
        published=published,
        modified=modified,
        url=row.url or f"https://osv.dev/vulnerability/{row.advisory_id}",
        confidence=1.0 if component.version_source == "lockfile" else 0.7,
    )


def active_advisories(db: Session) -> list[CustomAdvisory]:
    return list(db.scalars(select(CustomAdvisory).where(CustomAdvisory.active.is_(True))))


def merge(
    db: Session | None,
    components: list[ParsedComponent],
    hits: dict[str, list[Hit]],
    meta: LookupMeta,
) -> tuple[dict[str, list[Hit]], LookupMeta]:
    """Add curated matches to an OSV result set (never replaces it)."""
    if db is None or not components:
        return hits, meta
    try:
        rows = active_advisories(db)
    except Exception:  # a missing table must not break scanning
        return hits, meta
    if not rows:
        return hits, meta

    matched = 0
    for component in components:
        for row in rows:
            if not _same_package(row, component):
                continue
            if not version_matches(component.version, row.affected):
                continue
            bucket = hits.setdefault(component.key, [])
            if any(existing.advisory_id == row.advisory_id for existing in bucket):
                continue
            bucket.append(to_hit(row, component))
            matched += 1

    if matched:
        meta = LookupMeta(
            source=meta.source,
            fetched_at=meta.fetched_at,
            advisory_count=meta.advisory_count + matched,
            degraded_reason=meta.degraded_reason,
            curated_count=matched,
        )
    return hits, meta


def next_id(db: Session) -> str:
    year = datetime.now(timezone.utc).year
    existing = [
        row.advisory_id
        for row in db.scalars(select(CustomAdvisory).where(CustomAdvisory.advisory_id.like(f"{ID_PREFIX}{year}-%")))
    ]
    numbers = []
    for value in existing:
        try:
            numbers.append(int(value.rsplit("-", 1)[-1]))
        except ValueError:
            continue
    return f"{ID_PREFIX}{year}-{(max(numbers) + 1) if numbers else 1:03d}"


def validate(payload: dict) -> tuple[dict, list[str]]:
    """Normalise an admin payload; returns (clean, errors)."""
    errors: list[str] = []
    package = str(payload.get("package") or "").strip()
    if not package:
        errors.append("Package name is required.")
    if len(package) > 200:
        errors.append("Package name is too long (200 characters max).")

    ecosystem = normalise_ecosystem(payload.get("ecosystem"))
    affected = str(payload.get("affected") or "").strip() or "*"
    if not spec_is_valid(affected):
        errors.append("Affected range must look like <1.2.3, >=1.0,<2.0, =1.2.3 or *.")

    severity = str(payload.get("severity") or "high").strip().lower()
    if severity not in _SEVERITIES:
        errors.append("Severity must be one of critical, high, medium, low, info.")

    cvss: float | None = None
    raw_cvss = payload.get("cvss_score")
    if raw_cvss not in (None, ""):
        try:
            cvss = float(raw_cvss)
            if not 0.0 <= cvss <= 10.0:
                errors.append("CVSS must be between 0 and 10.")
        except (TypeError, ValueError):
            errors.append("CVSS must be a number.")

    advisory_id = str(payload.get("advisory_id") or "").strip()
    if advisory_id and not advisory_id.upper().startswith(ID_PREFIX):
        advisory_id = ID_PREFIX + advisory_id.upper()
    if advisory_id and len(advisory_id) > 80:
        errors.append("Advisory id is too long.")

    summary = str(payload.get("summary") or "").strip()
    if len(summary) > 300:
        errors.append("Summary is too long (300 characters max).")
    details = str(payload.get("details") or "").strip()
    if len(details) > 4000:
        errors.append("Details are too long (4,000 characters max).")

    url = str(payload.get("url") or "").strip()
    if url and not (url.startswith("http://") or url.startswith("https://")):
        errors.append("Reference URL must start with http:// or https://.")
    if len(url) > 300:
        errors.append("Reference URL is too long.")

    aliases = payload.get("aliases") or []
    if isinstance(aliases, str):
        aliases = [part.strip() for part in aliases.split(",") if part.strip()]
    if not isinstance(aliases, list):
        aliases = []
    aliases = [str(alias)[:60] for alias in aliases][:8]

    clean = {
        "advisory_id": advisory_id,
        "package": package,
        "ecosystem": ecosystem,
        "affected": affected,
        "fixed_version": (str(payload.get("fixed_version") or "").strip() or None),
        "severity": severity,
        "cvss_score": cvss,
        "summary": summary or f"Curated advisory for {package}",
        "details": details,
        "url": url or None,
        "aliases": aliases,
        "active": bool(payload.get("active", True)),
    }
    return clean, errors


def serialise(row: CustomAdvisory) -> dict:
    return {
        "id": row.id,
        "advisory_id": row.advisory_id,
        "package": row.package,
        "ecosystem": normalise_ecosystem(row.ecosystem),
        "affected": row.affected,
        "fixed_version": row.fixed_version,
        "severity": row.severity,
        "cvss_score": row.cvss_score,
        "summary": row.summary,
        "details": row.details,
        "url": row.url,
        "aliases": list(row.aliases or []),
        "active": bool(row.active),
        "created_at": row.created_at.isoformat()[:19] if row.created_at else None,
        "updated_at": row.updated_at.isoformat()[:19] if row.updated_at else None,
    }


__all__ = [
    "ID_PREFIX",
    "active_advisories",
    "merge",
    "next_id",
    "normalise_ecosystem",
    "serialise",
    "spec_is_valid",
    "to_hit",
    "validate",
    "version_matches",
]
