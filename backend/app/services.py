"""Scan orchestration and API serialisation.

`run_scan` is the single place where a project is turned into stored evidence:
parse -> correlate -> score -> persist. The API, the demo seeder and the tests all
call it, so a demo scan is produced by exactly the same code path as a real one.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import delete, select

from . import cvss, graphutil, risk
from .advisories import AdvisoryService
from .models import Component, Edge, Finding, Scan
from .parsers import ROOT_KEY, ParseResult, build_any, build_result
from . import remediation
from .sbom import build_sbom

MAX_PROJECT_NAME = 120


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def clean_project_name(name: str | None, fallback: str) -> str:
    candidate = " ".join((name or "").split())[:MAX_PROJECT_NAME]
    return candidate or fallback


def run_scan(
    db,
    *,
    session_id: str,
    filename: str,
    text: str = "",
    project_name: str | None = None,
    is_demo: bool = False,
    archive: bytes | None = None,
) -> Scan:
    started = time.perf_counter()
    parsed: ParseResult = build_any(filename, text, archive)

    service = AdvisoryService(db)
    hits, meta = service.lookup(parsed.components)
    if getattr(meta, "curated_count", 0):
        parsed.warnings.append(
            f"{meta.curated_count} finding(s) come from owner-curated advisories (CT- prefix), not from OSV."
        )

    name_by_key = {component.key: component.name for component in parsed.components}
    name_by_key[ROOT_KEY] = parsed.root_name
    paths = graphutil.paths_from_root(parsed.edges)
    fans = graphutil.fan_in(parsed.edges)

    assessments: list[tuple[Component, Finding, float]] = []

    for component in parsed.components:
        for hit in hits.get(component.key, []):
            dependents = fans.get(component.key, 0)
            top_reach = graphutil.top_level_reach(paths, component.key)
            assessment = risk.assess(hit, component, dependents, top_reach)
            path_keys = paths.get(component.key) or [ROOT_KEY, component.key]
            path_names = [name_by_key.get(key, key) for key in path_keys]

            findings_row = Finding(
                component_key=component.key,
                advisory_id=hit.advisory_id,
                aliases=hit.aliases,
                summary=hit.summary,
                detail_snippet=hit.detail_snippet,
                severity_label=hit.severity_label,
                cvss_score=hit.cvss_score,
                cvss_vector=hit.cvss_vector,
                confidence=hit.confidence,
                risk_score=assessment.score,
                risk_factors=assessment.factors,
                affected_range=hit.affected_range,
                fixed_version=hit.fixed_version,
                url=hit.url,
                published=hit.published,
                modified=hit.modified,
                dependency_path=path_names,
                is_direct=component.scope != "transitive" and component.depth == 1,
                dependents=dependents,
            )
            assessments.append((component, findings_row, assessment.score))

    assessments.sort(key=lambda item: item[2], reverse=True)
    truncated = False
    if len(assessments) > 1500:
        assessments = assessments[:1500]
        truncated = True

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for _component, finding, _score in assessments:
        severity_counts[finding.severity_label] = severity_counts.get(finding.severity_label, 0) + 1

    warnings = list(parsed.warnings)
    if meta.degraded_reason:
        warnings.append(meta.degraded_reason)
    if truncated:
        warnings.append("Finding list truncated at 1500 entries; worst findings are kept.")

    completed = _now()
    duration_ms = int((time.perf_counter() - started) * 1000)
    scores = [item[2] for item in assessments]
    worst = "none"
    for label in ("critical", "high", "medium", "low", "info"):
        if severity_counts.get(label):
            worst = label
            break

    scan = Scan(
        id=str(uuid.uuid4()),
        session_id=session_id,
        is_demo=is_demo,
        project_name=clean_project_name(project_name, parsed.root_name),
        filename=filename[:200],
        ecosystem=parsed.ecosystem,
        kind=parsed.kind,
        status="completed",
        warnings=warnings,
        component_count=len(parsed.components),
        finding_count=len(assessments),
        risk_score=risk.project_risk(scores),
        severity_counts=severity_counts,
        data_source=meta.source,
        source_fetched_at=meta.fetched_at,
        created_at=completed,
        completed_at=completed,
        duration_ms=duration_ms,
        error=None,
    )
    db.add(scan)
    db.flush()

    db.add_all(
        Component(
            scan_id=scan.id,
            key=component.key,
            name=component.name,
            version=component.version,
            ecosystem=component.ecosystem,
            scope=component.scope,
            version_source=component.version_source,
            declared=component.declared,
            depth=component.depth if component.depth < 99 else 1,
        )
        for component in parsed.components
    )
    seen_edges: set[tuple[str, str]] = set()
    edge_rows = []
    for parent, child in parsed.edges:
        if (parent, child) in seen_edges:
            continue
        seen_edges.add((parent, child))
        edge_rows.append(Edge(scan_id=scan.id, parent=parent, child=child))
    db.add_all(edge_rows)

    for _component, finding, _score in assessments:
        finding.scan_id = scan.id
        db.add(finding)

    db.commit()
    return scan


# ---------------------------------------------------------------------------
# serialisation
# ---------------------------------------------------------------------------

def _finding_dto(finding: Finding, component: Component | None) -> dict:
    return {
        "id": finding.id,
        "component_key": finding.component_key,
        "component_name": component.name if component else finding.component_key,
        "component_version": component.version if component else None,
        "ecosystem": component.ecosystem if component else None,
        "scope": component.scope if component else "unknown",
        "advisory_id": finding.advisory_id,
        "malicious": finding.advisory_id.upper().startswith("MAL-"),
        "aliases": finding.aliases or [],
        "summary": finding.summary,
        "detail_snippet": finding.detail_snippet,
        "severity_label": finding.severity_label,
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
        "confidence": finding.confidence,
        "risk_score": finding.risk_score,
        "risk_factors": finding.risk_factors or [],
        "affected_range": finding.affected_range,
        "fixed_version": finding.fixed_version,
        "url": finding.url,
        "published": finding.published,
        "modified": finding.modified,
        "dependency_path": finding.dependency_path or [],
        "is_direct": finding.is_direct,
        "dependents": finding.dependents,
        "remediation": remediation.plan(
            package=component.name if component else finding.component_key,
            installed=component.version if component else None,
            ecosystem=component.ecosystem if component else None,
            fixed_version=finding.fixed_version,
            is_direct=finding.is_direct,
            dependents=finding.dependents,
            path_names=finding.dependency_path or [],
            confidence=finding.confidence,
            malicious=finding.advisory_id.upper().startswith("MAL-"),
            advisory_id=finding.advisory_id,
            scope=component.scope if component else "unknown",
        ).as_dict(),
    }


def scan_children(db, scan_id: str) -> tuple[list[Component], list[Edge], list[Finding]]:
    components = list(db.scalars(select(Component).where(Component.scan_id == scan_id)))
    edges = list(db.scalars(select(Edge).where(Edge.scan_id == scan_id)))
    findings = list(
        db.scalars(select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.risk_score.desc()))
    )
    return components, edges, findings


def serialise_scan(db, scan: Scan, *, include_graph: bool = True) -> dict:
    components, edges, findings = scan_children(db, scan.id)
    by_key = {component.key: component for component in components}
    finding_dtos = [_finding_dto(finding, by_key.get(finding.component_key)) for finding in findings]

    risk_by_key = {finding.component_key: finding.risk_score for finding in findings}
    top_severity: dict[str, str] = {}
    for finding in findings:
        current = top_severity.get(finding.component_key)
        if current is None or cvss.severity_rank(finding.severity_label) > cvss.severity_rank(current):
            top_severity[finding.component_key] = finding.severity_label

    component_dtos = [
        {
            "key": component.key,
            "name": component.name,
            "version": component.version,
            "ecosystem": component.ecosystem,
            "scope": component.scope,
            "version_source": component.version_source,
            "declared": component.declared,
            "depth": component.depth,
            "risk_score": risk_by_key.get(component.key, 0),
            "worst_severity": top_severity.get(component.key),
        }
        for component in components
    ]
    edge_dtos = [{"source": edge.parent, "target": edge.child} for edge in edges]

    payload = {
        "id": scan.id,
        "project_name": scan.project_name,
        "filename": scan.filename,
        "ecosystem": scan.ecosystem,
        "kind": scan.kind,
        "status": scan.status,
        "created_at": _iso(scan.created_at),
        "completed_at": _iso(scan.completed_at),
        "duration_ms": scan.duration_ms,
        "data_source": scan.data_source,
        "source_fetched_at": scan.source_fetched_at,
        "is_demo": bool(scan.is_demo),
        "summary": {
            "component_count": scan.component_count,
            "finding_count": scan.finding_count,
            "risk_score": round(scan.risk_score or 0, 1),
            "severity_counts": scan.severity_counts or {},
            "worst_severity": next(
                (label for label in ("critical", "high", "medium", "low", "info") if (scan.severity_counts or {}).get(label)),
                "none",
            ),
            "warnings": scan.warnings or [],
        },
        "components": component_dtos,
        "findings": finding_dtos,
    }
    if include_graph:
        payload["graph"] = {
            "nodes": component_dtos,
            "edges": edge_dtos,
            "root": {"key": ROOT_KEY, "name": scan.project_name},
        }
    return payload


def list_scans(db, session_id: str, limit: int = 40) -> list[dict]:
    rows = list(
        db.scalars(
            select(Scan)
            .where((Scan.session_id == session_id) | (Scan.is_demo.is_(True)))
            .order_by(Scan.created_at.desc())
            .limit(limit)
        )
    )
    output = []
    for scan in rows:
        output.append(
            {
                "id": scan.id,
                "project_name": scan.project_name,
                "filename": scan.filename,
                "ecosystem": scan.ecosystem,
                "kind": scan.kind,
                "status": scan.status,
                "created_at": _iso(scan.created_at),
                "component_count": scan.component_count,
                "finding_count": scan.finding_count,
                "risk_score": round(scan.risk_score or 0, 1),
                "severity_counts": scan.severity_counts or {},
                "worst_severity": next(
                    (label for label in ("critical", "high", "medium", "low", "info") if (scan.severity_counts or {}).get(label)),
                    "none",
                ),
                "data_source": scan.data_source,
                "is_demo": bool(scan.is_demo),
                "duration_ms": scan.duration_ms,
            }
        )
    return output


def get_scan(db, scan_id: str, session_id: str) -> Scan | None:
    scan = db.get(Scan, scan_id)
    if scan is None:
        return None
    if scan.session_id == session_id or scan.is_demo:
        return scan
    return None


def delete_scan(db, scan_id: str, session_id: str) -> bool:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.is_demo or scan.session_id != session_id:
        return False
    for table in (Finding, Edge, Component):
        db.execute(delete(table).where(table.scan_id == scan_id))
    db.delete(scan)
    db.commit()
    return True


def export_sbom(db, scan: Scan) -> dict:
    components, edges, findings = scan_children(db, scan.id)
    payload = serialise_scan(db, scan, include_graph=False)
    return build_sbom(
        scan_id=scan.id,
        project_name=scan.project_name,
        project_version=None,
        components=[
            {"key": component.key, "name": component.name, "version": component.version,
             "ecosystem": component.ecosystem, "scope": component.scope,
             "depth": component.depth, "version_source": component.version_source}
            for component in components
        ],
        edges=[{"source": edge.parent, "target": edge.child} for edge in edges],
        findings=payload["findings"],
        created_at=_iso(scan.created_at),
    )


# ---------------------------------------------------------------------------
# what-if simulation
# ---------------------------------------------------------------------------

def simulate_upgrade(db, scan: Scan, component_key: str, new_version: str) -> dict:
    components, edges, findings = scan_children(db, scan.id)
    component = next((item for item in components if item.key == component_key), None)
    if component is None:
        raise LookupError("Component not found in this scan.")

    from .parsers import ParsedComponent

    candidate = ParsedComponent(
        key=component.key,
        name=component.name,
        version=new_version,
        ecosystem=component.ecosystem,
        scope=component.scope,
        version_source="lockfile",
        declared=new_version,
        depth=component.depth,
    )
    service = AdvisoryService(db)
    hits, meta = service.lookup([candidate])

    fans = graphutil.fan_in([(edge.parent, edge.child) for edge in edges])
    paths = graphutil.paths_from_root([(edge.parent, edge.child) for edge in edges])
    after_hits = hits.get(candidate.key, [])
    after_items = []
    for hit in after_hits:
        assessment = risk.assess(
            hit, candidate, fans.get(component.key, 0), graphutil.top_level_reach(paths, component.key)
        )
        after_items.append(
            {
                "advisory_id": hit.advisory_id,
                "severity_label": hit.severity_label,
                "risk_score": assessment.score,
            }
        )

    before_items = [
        {
            "advisory_id": finding.advisory_id,
            "severity_label": finding.severity_label,
            "risk_score": finding.risk_score,
        }
        for finding in findings
        if finding.component_key == component_key
    ]
    before_ids = {item["advisory_id"] for item in before_items}
    after_ids = {item["advisory_id"] for item in after_items}

    def block(items: list[dict]) -> dict:
        return {
            "count": len(items),
            "max_risk": round(max((item["risk_score"] for item in items), default=0.0), 1),
            "worst_severity": next(
                (
                    label
                    for label in ("critical", "high", "medium", "low", "info")
                    if any(item["severity_label"] == label for item in items)
                ),
                "none",
            ),
        }

    return {
        "package": {"key": component.key, "name": component.name, "ecosystem": component.ecosystem},
        "from_version": component.version,
        "to_version": new_version,
        "before": block(before_items),
        "after": block(after_items),
        "resolved": sorted(before_ids - after_ids),
        "remaining": sorted(before_ids & after_ids),
        "introduced": sorted(after_ids - before_ids),
        "data_source": meta.source,
        "confidence_note": (
            "Simulation assumes no other package pins a different version. Treat it as an estimate and review before upgrading."
        ),
    }


# ---------------------------------------------------------------------------
# dashboard aggregation
# ---------------------------------------------------------------------------

def overview(db, session_id: str) -> dict:
    scans = list_scans(db, session_id, limit=200)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    total_findings = 0
    for scan in scans:
        for key in counts:
            counts[key] += int((scan.get("severity_counts") or {}).get(key, 0))
        total_findings += scan["finding_count"]

    top_findings = []
    seen_advisories: set[str] = set()
    for scan in scans[:12]:
        row = db.get(Scan, scan["id"])
        if row is None:
            continue
        _components, _edges, findings = scan_children(db, row.id)
        by_key = {component.key: component for component in _components}
        for finding in findings[:8]:
            marker = f"{finding.advisory_id}:{finding.component_key}"
            if marker in seen_advisories:
                continue
            seen_advisories.add(marker)
            dto = _finding_dto(finding, by_key.get(finding.component_key))
            dto["scan_id"] = row.id
            dto["project_name"] = row.project_name
            top_findings.append(dto)
    top_findings.sort(key=lambda item: item["risk_score"], reverse=True)

    return {
        "scan_count": len(scans),
        "total_components": sum(scan["component_count"] for scan in scans),
        "total_findings": total_findings,
        "severity_counts": counts,
        "average_risk": round(
            sum(scan["risk_score"] for scan in scans) / len(scans), 1
        ) if scans else 0.0,
        "worst_risk": max((scan["risk_score"] for scan in scans), default=0.0),
        "recent_scans": scans[:8],
        "top_findings": top_findings[:6],
        "data_sources": sorted({scan["data_source"] for scan in scans}),
    }
