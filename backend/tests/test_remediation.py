from __future__ import annotations

from app.remediation import plan


def test_direct_dependency_gets_a_one_line_upgrade() -> None:
    result = plan(
        package="lodash",
        installed="4.17.15",
        ecosystem="npm",
        fixed_version="4.17.21",
        is_direct=True,
        dependents=0,
        advisory_id="GHSA-29mw-wpgm-hmr9",
    )
    assert result.effort == "low"
    assert "lodash" in result.summary and "4.17.21" in result.summary
    assert result.steps[0]["command"] == "npm install lodash@4.17.21 --save-exact"
    # every step is actionable text, never an empty card
    assert all(step["title"] and step["detail"] for step in result.steps)


def test_pypi_direct_dependency_uses_pip() -> None:
    result = plan(
        package="django",
        installed="3.0.0",
        ecosystem="PyPI",
        fixed_version="3.2.25",
        is_direct=True,
        dependents=0,
        advisory_id="GHSA-x",
    )
    assert 'pip install "django==3.2.25"' == result.steps[0]["command"]


def test_transitive_dependency_prefers_the_parent_but_offers_an_override() -> None:
    result = plan(
        package="minimist",
        installed="1.2.0",
        ecosystem="npm",
        fixed_version="1.2.6",
        is_direct=False,
        dependents=3,
        path_names=["acme-web", "mkdirp", "minimist"],
        advisory_id="GHSA-x",
    )
    assert result.effort == "medium"
    assert "mkdirp" in result.summary, "the project name must not be treated as the parent"
    assert result.steps[0]["command"] == "npm install mkdirp@latest --save-exact"
    assert 'overrides.minimist="1.2.6"' in result.steps[1]["command"]


def test_no_fix_means_contain_and_track() -> None:
    result = plan(
        package="tiny-pkg",
        installed="0.1.0",
        ecosystem="npm",
        fixed_version=None,
        is_direct=True,
        dependents=4,
        advisory_id="GHSA-nofix",
    )
    assert result.effort == "high"
    assert "No patch" in result.summary
    titles = " ".join(step["title"] for step in result.steps)
    assert "Watch the advisory" in titles
    assert result.caveat


def test_malicious_release_says_remove_not_upgrade() -> None:
    result = plan(
        package="updkernels",
        installed="1.0.0",
        ecosystem="npm",
        fixed_version=None,
        is_direct=True,
        dependents=0,
        malicious=True,
        advisory_id="MAL-2024-11482",
    )
    assert "Replace" in result.summary
    assert result.steps[0]["command"] == "npm uninstall updkernels"
    assert "malicious" in result.steps[0]["detail"].lower()


def test_range_only_match_warns_about_the_inferred_version() -> None:
    result = plan(
        package="express",
        installed=None,
        ecosystem="npm",
        fixed_version="4.19.2",
        is_direct=True,
        dependents=0,
        confidence=0.45,
        advisory_id="GHSA-x",
    )
    assert result.caveat and "range" in result.caveat


def test_dev_dependency_without_fix_is_contained() -> None:
    result = plan(
        package="jest-util",
        installed="26.0.0",
        ecosystem="npm",
        fixed_version=None,
        is_direct=False,
        dependents=1,
        scope="dev",
        advisory_id="GHSA-x",
    )
    titles = " ".join(step["title"] for step in result.steps)
    assert "out of production" in titles
