"""Transparent risk scoring.

Every finding gets a 0-100 priority score built from named, printable factors.
There is no machine-learning black box: a reviewer can re-add the numbers and get
the same answer, which is the whole point of an "explainable" risk platform.

Formula (documented in docs/ARCHITECTURE.md):

    raw = severity + dependency_role + blast_radius + fix_gap
    score = min(100, raw * confidence_multiplier)

* severity           0-55  from the CVSS v3 base score (11 x score)
* dependency_role     6-16 direct code paths weigh more than dev-only tools
* blast_radius        0-14 more dependents = more places the risk travels to
* fix_gap             0-9  no published fix means you cannot simply upgrade
* confidence          0.55-1.00 evidence quality (exact lockfile version vs range)
"""

from __future__ import annotations

from dataclasses import dataclass

from .advisories import Hit
from .parsers import ParsedComponent

_FALLBACK_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 1.0, "unknown": 4.5}


@dataclass
class Assessment:
    score: float
    band: str
    factors: list[dict]
    confidence: float


def _band(score: float) -> str:
    if score >= 70:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 30:
        return "medium"
    if score >= 15:
        return "low"
    return "info"


def assess(hit: Hit, component: ParsedComponent, dependents: int, top_level_reach: bool) -> Assessment:
    if hit.malicious:
        # OSV publishes no CVSS for `MAL-*` records; the finding itself is the risk.
        severity_score = 9.5
        severity_reason = "Malicious package release: OSV publishes no CVSS score, so it is scored as critical."
    elif hit.cvss_score is not None:
        severity_score = hit.cvss_score
        severity_reason = f"CVSS {severity_score:.1f} ({hit.severity_label}) from vector {hit.cvss_vector}"
    else:
        severity_score = _FALLBACK_SCORE.get(hit.severity_label, 4.5)
        severity_reason = f"CVSS {severity_score:.1f} ({hit.severity_label}) from the advisory's declared severity"
    severity_points = round(severity_score * 5.5, 1)

    if component.scope == "dev":
        role_points, role_reason = 6.0, "Development-only dependency: reaches production only through tooling."
    elif component.scope == "direct" or component.depth == 1:
        role_points, role_reason = 16.0, "Declared directly by this project: one import away from your code."
    else:
        role_points, role_reason = 7.0, "Transitive dependency: pulled in through another package."

    blast_points = min(14.0, round(3.2 * max(0, dependents), 1))
    if dependents > 0:
        blast_reason = (
            f"{dependents} package{'s' if dependents != 1 else ''} depend on it"
            + (" and it reaches a top-level dependency." if top_level_reach else ".")
        )
    else:
        blast_reason = "No other package depends on it; impact stays local to this package."

    if hit.fixed_version:
        fix_points, fix_reason = 0.0, f"A fixed release exists ({hit.fixed_version}), so an upgrade path is available."
    else:
        fix_points, fix_reason = 9.0, "No fixed release is published for this advisory yet."

    raw = severity_points + role_points + blast_points + fix_points
    multiplier = round(0.55 + 0.45 * hit.confidence, 2)
    score = round(min(100.0, raw * multiplier), 1)

    factors = [
        {
            "key": "severity",
            "label": "Advisory severity",
            "points": severity_points,
            "reason": severity_reason,
        },
        {"key": "role", "label": "Dependency role", "points": role_points, "reason": role_reason},
        {"key": "blast", "label": "Blast radius", "points": blast_points, "reason": blast_reason},
        {"key": "fix", "label": "Fix availability", "points": fix_points, "reason": fix_reason},
        {
            "key": "confidence",
            "label": "Evidence multiplier",
            "points": multiplier,
            "reason": (
                f"Evidence confidence {int(hit.confidence * 100)}%: "
                + ("exact installed version from a lockfile." if component.version_source == "lockfile" else
                   "exact version declared in a manifest." if component.version is not None else
                   "only a version range is known, so this match is an estimate.")
            ),
        },
    ]

    return Assessment(score=score, band=_band(score), factors=factors, confidence=hit.confidence)


def project_risk(finding_scores: list[float]) -> float:
    """Project exposure = worst finding, nudged up when problems compound."""
    if not finding_scores:
        return 0.0
    worst = max(finding_scores)
    extra = min(12.0, 1.5 * max(0, len(finding_scores) - 1))
    return round(min(100.0, worst + extra), 1)
