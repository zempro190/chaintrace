from __future__ import annotations

from app.advisories import Hit
from app.parsers import ParsedComponent
from app.risk import assess, project_risk


def _hit(**overrides) -> Hit:
    base = dict(
        advisory_id="GHSA-test-1",
        summary="Test advisory",
        detail_snippet="detail",
        severity_label="high",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        aliases=[],
        affected_range="< 2.0.0",
        fixed_version="2.0.0",
        url="https://osv.dev/vulnerability/GHSA-test-1",
        confidence=0.95,
    )
    base.update(overrides)
    return Hit(**base)


def _component(scope: str = "direct", depth: int = 1, source: str = "lockfile") -> ParsedComponent:
    return ParsedComponent(
        key=f"npm|pkg@{depth}",
        name="pkg",
        version="1.0.0",
        ecosystem="npm",
        scope=scope,
        version_source=source,
        depth=depth,
    )


def test_assessment_is_deterministic() -> None:
    first = assess(_hit(), _component(), dependents=2, top_level_reach=True)
    second = assess(_hit(), _component(), dependents=2, top_level_reach=True)
    assert first.score == second.score
    assert first.band == second.band


def test_direct_dependencies_outrank_transitive_ones() -> None:
    direct = assess(_hit(), _component("direct", 1), dependents=0, top_level_reach=False)
    transitive = assess(_hit(), _component("transitive", 3), dependents=0, top_level_reach=False)
    assert direct.score > transitive.score


def test_missing_fix_increases_priority() -> None:
    with_fix = assess(_hit(), _component(), dependents=0, top_level_reach=False)
    without_fix = assess(_hit(fixed_version=None), _component(), dependents=0, top_level_reach=False)
    assert without_fix.score > with_fix.score


def test_blast_radius_increases_priority() -> None:
    local = assess(_hit(), _component(), dependents=0, top_level_reach=False)
    spread = assess(_hit(), _component(), dependents=5, top_level_reach=True)
    assert spread.score > local.score


def test_low_confidence_is_discounted() -> None:
    certain = assess(_hit(confidence=0.95), _component(), dependents=1, top_level_reach=False)
    estimate = assess(_hit(confidence=0.45), _component(), dependents=1, top_level_reach=False)
    assert estimate.score < certain.score


def test_every_factor_carries_a_human_readable_reason() -> None:
    assessment = assess(_hit(), _component(), dependents=3, top_level_reach=True)
    assert len(assessment.factors) == 5
    for factor in assessment.factors:
        assert factor["label"] and factor["reason"]
        assert isinstance(factor["points"], (int, float))


def test_band_thresholds() -> None:
    assert assess(_hit(cvss_score=9.8), _component(), dependents=6, top_level_reach=True).band in {
        "critical",
        "high",
    }
    low = assess(_hit(cvss_score=1.0, severity_label="low"), _component("dev", 5), dependents=0, top_level_reach=False)
    assert low.band in {"info", "low"}


def test_project_risk_uses_worst_finding_and_compounds() -> None:
    assert project_risk([]) == 0.0
    assert project_risk([50.0]) == 50.0
    assert project_risk([50.0, 40.0, 30.0]) > 50.0
    assert project_risk([100.0] * 20) <= 100.0


def test_malicious_record_scores_critical_without_cvss() -> None:
    # OSV `MAL-*` records publish no CVSS; treating them as unknown would bury malware.
    malicious = _hit(
        advisory_id="MAL-2024-11482",
        summary="Malicious code in updkernels (npm)",
        severity_label="critical",
        cvss_score=None,
        cvss_vector=None,
        fixed_version=None,
        confidence=1.0,
        malicious=True,
    )
    assessment = assess(malicious, _component(), dependents=0, top_level_reach=False)
    severity = next(f for f in assessment.factors if f["key"] == "severity")
    assert severity["points"] == 52.2
    assert "Malicious" in severity["reason"]
    assert assessment.band == "critical"
