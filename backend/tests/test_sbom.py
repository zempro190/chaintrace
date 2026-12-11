from __future__ import annotations

from app.sbom import build_sbom, purl, validate_sbom


def _components() -> list[dict]:
    return [
        {"key": "npm|lodash@4.17.15", "name": "lodash", "version": "4.17.15",
         "ecosystem": "npm", "scope": "direct", "depth": 1, "version_source": "lockfile"},
        {"key": "npm|@babel/core@7.0.0", "name": "@babel/core", "version": "7.0.0",
         "ecosystem": "npm", "scope": "transitive", "depth": 2, "version_source": "lockfile"},
    ]


def test_purl_encoding_for_scoped_packages() -> None:
    assert purl("npm", "lodash", "4.17.15") == "pkg:npm/lodash@4.17.15"
    assert purl("npm", "@babel/core", "7.0.0") == "pkg:npm/%40babel/core@7.0.0"
    assert purl("PyPI", "requests", "2.19.0") == "pkg:pypi/requests@2.19.0"
    assert purl("PyPI", "requests", None) == "pkg:pypi/requests"


def test_bom_is_structurally_valid() -> None:
    bom = build_sbom(
        scan_id="00000000-0000-0000-0000-000000000000",
        project_name="demo",
        project_version="1.0.0",
        components=_components(),
        edges=[{"source": "root", "target": "npm|lodash@4.17.15"}],
        findings=[
            {
                "component_key": "npm|lodash@4.17.15",
                "advisory_id": "GHSA-test",
                "summary": "Test",
                "severity_label": "high",
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "affected_range": "< 4.17.19",
                "url": "https://osv.dev/vulnerability/GHSA-test",
            }
        ],
    )
    assert validate_sbom(bom) == []
    assert bom["specVersion"] == "1.5"
    assert len(bom["components"]) == 2
    assert bom["vulnerabilities"][0]["id"] == "GHSA-test"
    assert bom["serialNumber"].startswith("urn:uuid:")


def test_bom_handles_advisories_without_cvss() -> None:
    bom = build_sbom(
        scan_id="2",
        project_name="demo",
        project_version=None,
        components=_components(),
        edges=[],
        findings=[
            {
                "component_key": "npm|lodash@4.17.15",
                "advisory_id": "GHSA-no-cvss",
                "summary": "Missing vector",
                "severity_label": "unknown",
                "cvss_score": None,
                "cvss_vector": None,
                "affected_range": None,
                "url": None,
            }
        ],
    )
    assert validate_sbom(bom) == []
    assert bom["vulnerabilities"][0]["ratings"][0]["method"] == "CVSSv3"


def test_validator_catches_broken_refs() -> None:
    bom = build_sbom(
        scan_id="1",
        project_name="demo",
        project_version=None,
        components=_components(),
        edges=[{"source": "root", "target": "missing"}],
        findings=[],
    )
    problems = validate_sbom(bom)
    assert any("dependsOn" in problem for problem in problems)
