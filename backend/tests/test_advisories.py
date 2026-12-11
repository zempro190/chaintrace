from __future__ import annotations

from app.advisories import _build_hit
from app.parsers import ParsedComponent


def _component(version: str = "1.0.0") -> ParsedComponent:
    return ParsedComponent(
        key=f"npm|updkernels@{version}",
        name="updkernels",
        version=version,
        ecosystem="npm",
        scope="direct",
        version_source="lockfile",
        depth=1,
    )


def _malicious_payload() -> dict:
    return {
        "id": "MAL-2024-11482",
        "summary": "Malicious code in updkernels (npm)",
        "details": "Published malicious package.",
        "affected": [
            {"package": {"name": "updkernels", "ecosystem": "npm"}, "versions": ["1.0.0"]}
        ],
    }


def test_malicious_record_is_flagged_critical_without_cvss() -> None:
    hit = _build_hit(_malicious_payload(), _component(), version_known=True)
    assert hit is not None
    assert hit.malicious is True
    assert hit.severity_label == "critical"
    assert hit.cvss_score is None
    assert hit.affected_range == "Exact version(s) listed in the record"


def test_malicious_record_does_not_match_other_versions() -> None:
    assert _build_hit(_malicious_payload(), _component("1.0.1"), version_known=True) is None


def test_regular_advisory_is_not_marked_malicious() -> None:
    payload = {
        "id": "GHSA-29mw-wpgm-hmr9",
        "summary": "Regular expression denial of service in lodash",
        "details": "ReDoS.",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
        "affected": [
            {
                "package": {"name": "updkernels", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
            }
        ],
    }
    hit = _build_hit(payload, _component(), version_known=True)
    assert hit is not None
    assert hit.malicious is False
    assert hit.severity_label == "high"
    assert hit.cvss_score == 7.5
    assert hit.fixed_version == "2.0.0"
