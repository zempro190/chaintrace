"""Advisory correlation against OSV.

Three data paths, and every response says which one it used:

``live``      fresh queries to api.osv.dev
``cache``     previously fetched advisories re-used inside the TTL window
``snapshot``  bundled, dated advisory copy used when the network is unavailable

The snapshot exists so a live demo never shows a blank screen on bad Wi-Fi. It is
dated, and the UI surfaces that date instead of hiding it.
"""

from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import cmp_to_key
from pathlib import Path

import httpx
from sqlalchemy import select

from . import cvss
from .config import DATA_DIR, settings
from .parsers import ParsedComponent
from .versions import compare

logger = logging.getLogger("chaintrace.advisories")

SNAPSHOT_PATH = DATA_DIR / "osv_snapshot.json"


@dataclass
class Hit:
    """One advisory affecting one component."""

    advisory_id: str
    summary: str
    detail_snippet: str
    severity_label: str
    cvss_score: float | None
    cvss_vector: str | None
    aliases: list[str] = field(default_factory=list)
    affected_range: str | None = None
    fixed_version: str | None = None
    published: str | None = None
    modified: str | None = None
    url: str | None = None
    confidence: float = 0.9
    malicious: bool = False


@dataclass
class LookupMeta:
    source: str
    fetched_at: str
    advisory_count: int
    degraded_reason: str | None = None
    curated_count: int = 0


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _osv_name(component: ParsedComponent) -> str:
    if component.ecosystem == "PyPI":
        return component.name.replace("_", "-").lower()
    return component.name


def _range_text(ranges: list[dict]) -> str | None:
    for entry in ranges:
        events = entry.get("events") or []
        introduced = None
        for event in events:
            if "introduced" in event:
                introduced = event["introduced"]
            elif "fixed" in event and introduced is not None:
                return f">= {introduced}, < {event['fixed']}"
            elif "last_affected" in event and introduced is not None:
                return f">= {introduced}, <= {event['last_affected']}"
        if introduced is not None:
            return f">= {introduced}"
    return None


def _fixed_version(ranges: list[dict], installed: str | None) -> str | None:
    candidates: list[str] = []
    for entry in ranges:
        for event in entry.get("events") or []:
            fixed = event.get("fixed")
            if fixed and (installed is None or compare(str(fixed), installed) > 0):
                candidates.append(str(fixed))
    if not candidates:
        return None
    candidates.sort(key=cmp_to_key(compare))
    return candidates[0]


def in_affected(version: str | None, affected: dict) -> bool:
    """True when ``version`` falls inside the advisory's affected ranges.

    OSV ranges are a list of events: ``introduced`` opens a range, ``fixed`` or
    ``last_affected`` closes it. An unclosed ``introduced`` means "still affected".
    """
    if version is None:
        return True
    versions = affected.get("versions")
    if isinstance(versions, list) and versions:
        return any(compare(version, str(known)) == 0 for known in versions)

    for entry in affected.get("ranges") or []:
        if entry.get("type") == "GIT":
            continue
        open_intro: str | None = None
        for event in entry.get("events") or []:
            if "introduced" in event:
                if open_intro is not None and compare(version, open_intro) >= 0:
                    return True
                open_intro = str(event["introduced"])
            elif "fixed" in event and open_intro is not None:
                if compare(version, open_intro) >= 0 and compare(version, str(event["fixed"])) < 0:
                    return True
                open_intro = None
            elif "last_affected" in event and open_intro is not None:
                if compare(version, open_intro) >= 0 and compare(version, str(event["last_affected"])) <= 0:
                    return True
                open_intro = None
        if open_intro is not None and compare(version, open_intro) >= 0:
            return True
    return False


def _severity(payload: dict) -> tuple[str, float | None, str | None]:
    best_score: float | None = None
    best_vector: str | None = None
    for entry in payload.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        vector = str(entry.get("score") or "")
        score = cvss.base_score(vector)
        if score is not None and (best_score is None or score > best_score):
            best_score, best_vector = score, vector
    if best_score is None:
        db = payload.get("database_specific") or {}
        label = cvss.severity_from_label(db.get("severity") if isinstance(db, dict) else None)
        if label:
            return label, None, None
        return "unknown", None, None
    return cvss.severity_from_score(best_score), best_score, best_vector


def _snippet(details: str, limit: int = 420) -> str:
    text = " ".join((details or "").split())
    return text[: limit - 1] + "…" if len(text) > limit else text


def _build_hit(payload: dict, component: ParsedComponent, version_known: bool) -> Hit | None:
    affected_entries = [
        entry
        for entry in payload.get("affected") or []
        if isinstance(entry, dict) and _package_matches(entry.get("package") or {}, component)
    ]
    if not affected_entries:
        return None

    matches = [entry for entry in affected_entries if in_affected(component.version, entry)]
    if not matches:
        return None
    entry = matches[0]

    ranges = [item for item in entry.get("ranges") or [] if isinstance(item, dict)]
    label, score, vector = _severity(payload)
    advisory_id = str(payload.get("id") or "UNKNOWN")

    # Malicious-package records (OSV `MAL-*`) carry no CVSS by design: the finding is
    # "this release is malware", which outranks any severity number.
    summary = str(payload.get("summary") or "Unspecified advisory")[:300]
    malicious = advisory_id.upper().startswith("MAL-") or "malicious code" in summary.lower()
    if malicious:
        label, score, vector = "critical", None, None
    references = payload.get("references") or []
    url = None
    for reference in references:
        if isinstance(reference, dict) and str(reference.get("type", "")).upper() in {"ADVISORY", "WEB", "FIX"}:
            url = reference.get("url")
            break
    url = url or f"https://osv.dev/vulnerability/{advisory_id}"

    confidence = 0.95 if version_known else 0.45
    if version_known and component.version_source == "manifest":
        confidence = 0.8

    affected_range = _range_text(ranges)
    if affected_range is None and entry.get("versions"):
        affected_range = "Exact version(s) listed in the record"

    return Hit(
        advisory_id=advisory_id,
        summary=summary,
        detail_snippet=_snippet(str(payload.get("details") or "")),
        severity_label=label,
        cvss_score=score,
        cvss_vector=vector,
        aliases=[str(alias) for alias in payload.get("aliases") or [] if isinstance(alias, str)][:8],
        affected_range=affected_range,
        fixed_version=_fixed_version(ranges, component.version),
        published=str(payload.get("published") or "")[:19] or None,
        modified=str(payload.get("modified") or "")[:19] or None,
        url=str(url)[:300],
        confidence=confidence,
        malicious=malicious,
    )


def _package_matches(package: dict, component: ParsedComponent) -> bool:
    name = str(package.get("name") or "")
    ecosystem = str(package.get("ecosystem") or "")
    if ecosystem and ecosystem != component.ecosystem:
        if not (ecosystem == "PyPI" and component.ecosystem == "PyPI"):
            return False
    if component.ecosystem == "PyPI":
        return name.replace("_", "-").lower() == _osv_name(component)
    return name.lower() == component.name.lower()


class AdvisoryService:
    def __init__(self, db) -> None:
        self.db = db
        self._cache: dict[str, dict] = {}

    # -- cache -----------------------------------------------------------
    def _cached_payload(self, advisory_id: str, ttl: timedelta) -> dict | None:
        if advisory_id in self._cache:
            return self._cache[advisory_id]
        from .models import AdvisoryCache

        row = self.db.get(AdvisoryCache, advisory_id)
        if row and row.fetched_at:
            fetched = row.fetched_at
            if fetched.tzinfo is None:
                fetched = fetched.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) - fetched <= ttl:
                self._cache[advisory_id] = row.payload
                return row.payload
        return None

    def _store_payload(self, advisory_id: str, payload: dict) -> None:
        from .models import AdvisoryCache

        self._cache[advisory_id] = payload
        row = self.db.get(AdvisoryCache, advisory_id)
        if row is None:
            row = AdvisoryCache(advisory_id=advisory_id, payload=payload, fetched_at=datetime.now(timezone.utc))
            self.db.add(row)
        else:
            row.payload = payload
            row.fetched_at = datetime.now(timezone.utc)

    # -- public ----------------------------------------------------------
    def lookup(self, components: list[ParsedComponent]) -> tuple[dict[str, list[Hit]], LookupMeta]:
        hits, meta = self._lookup_osv(components)
        from . import curated

        return curated.merge(self.db, components, hits, meta)

    def _lookup_osv(self, components: list[ParsedComponent]) -> tuple[dict[str, list[Hit]], LookupMeta]:
        if not components:
            return {}, LookupMeta("live", _now_iso(), 0)

        ttl = timedelta(hours=settings.cache_ttl_hours)
        ids_by_index: dict[int, list[str]] = {}
        used_cache = False
        degraded: str | None = None

        with httpx.Client(
            timeout=settings.osv_timeout_seconds,
            headers={"User-Agent": f"CHAINTRACE/{settings.version} (+https://github.com/)"},
            follow_redirects=True,
        ) as client:
            try:
                ids_by_index = self._query_batch(client, components)
            except Exception as exc:  # network, DNS, rate limit, bad gateway…
                degraded = f"Advisory API unreachable ({type(exc).__name__}). Using bundled snapshot."
                logger.warning("OSV unavailable: %s", exc)
                return self._snapshot_lookup(components, degraded)

            unique_ids: list[str] = []
            seen: set[str] = set()
            for ids in ids_by_index.values():
                for advisory_id in ids:
                    if advisory_id not in seen:
                        seen.add(advisory_id)
                        unique_ids.append(advisory_id)
            truncated = False
            if len(unique_ids) > settings.advisory_detail_limit:
                unique_ids = unique_ids[: settings.advisory_detail_limit]
                truncated = True

            missing = [advisory_id for advisory_id in unique_ids if self._cached_payload(advisory_id, ttl) is None]
            used_cache = len(missing) < len(unique_ids)

            fetched = self._fetch_details(client, missing)
            if not fetched and missing:
                degraded = "Advisory detail fetch failed. Using cached and bundled data."
                return self._snapshot_lookup(components, degraded)

        payloads: dict[str, dict] = {}
        for advisory_id in unique_ids:
            cached = self._cached_payload(advisory_id, ttl)
            if cached is None:
                cached = fetched.get(advisory_id)
                if cached is not None:
                    self._store_payload(advisory_id, cached)
            if cached is not None:
                payloads[advisory_id] = cached

        hits: dict[str, list[Hit]] = {}
        for index, component in enumerate(components):
            for advisory_id in ids_by_index.get(index, []):
                payload = payloads.get(advisory_id)
                if payload is None:
                    continue
                hit = _build_hit(payload, component, version_known=component.version is not None)
                if hit is not None:
                    hits.setdefault(component.key, []).append(hit)

        for key in hits:
            hits[key].sort(key=lambda item: (-(item.cvss_score or 0), item.advisory_id))

        source = "cache" if used_cache else "live"
        meta = LookupMeta(source, _now_iso(), len(payloads))
        if truncated:
            meta.degraded_reason = f"Advisory detail fetch capped at {settings.advisory_detail_limit} entries."
        return hits, meta

    # -- internals -------------------------------------------------------
    def _query_batch(self, client: httpx.Client, components: list[ParsedComponent]) -> dict[int, list[str]]:
        results: dict[int, list[str]] = {}
        chunk = settings.advisory_batch_size

        for start in range(0, len(components), chunk):
            batch = components[start : start + chunk]
            queries = []
            for component in batch:
                query: dict = {"package": {"name": _osv_name(component), "ecosystem": component.ecosystem}}
                if component.version:
                    query["version"] = component.version
                queries.append(query)
            response = client.post(f"{settings.osv_base_url}/querybatch", json={"queries": queries})
            response.raise_for_status()
            payload = response.json()
            for offset, result in enumerate(payload.get("results") or []):
                if not isinstance(result, dict):
                    continue
                ids = [str(vuln.get("id")) for vuln in result.get("vulns") or [] if isinstance(vuln, dict) and vuln.get("id")]
                if ids:
                    results[start + offset] = ids
        return results

    def _fetch_details(self, client: httpx.Client, advisory_ids: list[str]) -> dict[str, dict]:
        fetched: dict[str, dict] = {}

        def one(advisory_id: str) -> tuple[str, dict | None]:
            try:
                response = client.get(f"{settings.osv_base_url}/vulns/{advisory_id}")
                response.raise_for_status()
                return advisory_id, response.json()
            except Exception as exc:  # keep going, one bad advisory should not fail a scan
                logger.debug("advisory %s failed: %s", advisory_id, exc)
                return advisory_id, None

        if not advisory_ids:
            return fetched
        with ThreadPoolExecutor(max_workers=12) as pool:
            for advisory_id, payload in pool.map(one, advisory_ids):
                if isinstance(payload, dict):
                    fetched[advisory_id] = payload
        return fetched

    def _snapshot_lookup(self, components: list[ParsedComponent], reason: str) -> tuple[dict[str, list[Hit]], LookupMeta]:
        payloads, generated_at = _load_snapshot()
        hits: dict[str, list[Hit]] = {}
        for component in components:
            for payload in payloads:
                hit = _build_hit(payload, component, version_known=component.version is not None)
                if hit is not None:
                    hits.setdefault(component.key, []).append(hit)
        for key in hits:
            hits[key].sort(key=lambda item: (-(item.cvss_score or 0), item.advisory_id))
        return hits, LookupMeta("snapshot", generated_at or _now_iso(), len(payloads), reason)


_SNAPSHOT_CACHE: tuple[list[dict], str] | None = None


def _load_snapshot() -> tuple[list[dict], str]:
    global _SNAPSHOT_CACHE
    if _SNAPSHOT_CACHE is not None:
        return _SNAPSHOT_CACHE
    try:
        raw = json.loads(Path(SNAPSHOT_PATH).read_text(encoding="utf-8"))
        payloads = [item for item in raw.get("vulns", []) if isinstance(item, dict)]
        generated = str(raw.get("generated_at") or "")
    except Exception:
        payloads, generated = [], ""
    _SNAPSHOT_CACHE = (payloads, generated)
    return _SNAPSHOT_CACHE
