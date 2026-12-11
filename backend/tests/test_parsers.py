from __future__ import annotations

import json
import pathlib

import pytest

from app.parsers import ParseError, build_result, detect_kind, parse_requirements

ROOT = pathlib.Path(__file__).resolve().parents[2]
SAMPLE_LOCK = ROOT / "sample-projects" / "acme-web" / "package-lock.json"


def test_requirements_handles_pins_extras_markers_and_comments() -> None:
    text = """
# comment only
requests==2.19.0
Django >= 3.2, < 4.0 ; python_version >= "3.8"
PyYAML==5.3.1  # inline comment
celery[redis]==5.0.0
-r other.txt
-e .
httpx>=0.27
"""
    result = parse_requirements(text)
    names = {component.name for component in result.components}
    assert {"requests", "Django", "PyYAML", "celery", "httpx"} <= names

    requests_component = next(component for component in result.components if component.name == "requests")
    assert requests_component.version == "2.19.0"
    assert requests_component.ecosystem == "PyPI"
    assert requests_component.scope == "direct"

    range_component = next(component for component in result.components if component.name == "httpx")
    assert range_component.version is None
    assert range_component.declared == ">=0.27"

    celery = next(component for component in result.components if component.name == "celery")
    assert celery.version == "5.0.0"

    assert any("flat" in warning for warning in result.warnings)


def test_requirements_rejects_empty_input() -> None:
    with pytest.raises(ParseError):
        parse_requirements("# only comments\n\n")


def test_package_json_marks_direct_and_dev() -> None:
    payload = {
        "name": "demo",
        "dependencies": {"lodash": "^4.17.15"},
        "devDependencies": {"jest": "26.0.0"},
        "peerDependencies": {"react": "18.2.0"},
    }
    result = build_result("package.json", json.dumps(payload))
    scopes = {component.name: component.scope for component in result.components}
    assert scopes["lodash"] == "direct"
    assert scopes["jest"] == "dev"
    assert scopes["react"] == "direct"

    lodash = next(component for component in result.components if component.name == "lodash")
    assert lodash.version is None  # a caret range is not an installed version
    react = next(component for component in result.components if component.name == "react")
    assert react.version == "18.2.0"


def test_lockfile_builds_real_transitive_graph() -> None:
    result = build_result("package-lock.json", SAMPLE_LOCK.read_text(encoding="utf-8"))
    assert result.ecosystem == "npm"
    keys = {component.key for component in result.components}

    assert "npm|lodash@4.17.15" in keys
    assert "npm|y18n@4.0.0" in keys
    edges = set(result.edges)
    assert ("root", "npm|yargs@15.4.1") in edges
    assert ("npm|yargs@15.4.1", "npm|y18n@4.0.0") in edges
    assert ("npm|express@4.17.1", "npm|accepts@1.3.7") in edges
    assert ("npm|accepts@1.3.7", "npm|mime-types@2.1.24") in edges

    by_key = {component.key: component for component in result.components}
    assert by_key["npm|lodash@4.17.15"].depth == 1
    assert by_key["npm|y18n@4.0.0"].depth == 2
    assert by_key["npm|mime-types@2.1.24"].depth == 3
    assert by_key["npm|y18n@4.0.0"].scope == "transitive"
    assert by_key["npm|lodash@4.17.15"].scope == "direct"


def test_lockfile_v1_nested_tree() -> None:
    payload = {
        "name": "legacy",
        "lockfileVersion": 1,
        "dependencies": {
            "express": {
                "version": "4.17.1",
                "requires": {"accepts": "~1.3.7"},
                "dependencies": {"accepts": {"version": "1.3.7"}},
            }
        },
    }
    result = build_result("package-lock.json", json.dumps(payload))
    keys = {component.key for component in result.components}
    assert "npm|express@4.17.1" in keys
    assert "npm|accepts@1.3.7" in keys
    assert ("npm|express@4.17.1", "npm|accepts@1.3.7") in set(result.edges)


def test_detect_kind_falls_back_to_content_for_pasted_text() -> None:
    kind, ecosystem = detect_kind("pasted.txt", "flask==1.1.1\nrequests==2.19.0\n")
    assert (kind, ecosystem) == ("pip-requirements", "PyPI")

    kind, ecosystem = detect_kind("pasted.txt", json.dumps({"dependencies": {"lodash": "4.17.15"}}))
    assert (kind, ecosystem) == ("npm-manifest", "npm")


def test_unsupported_input_is_rejected_with_a_useful_message() -> None:
    with pytest.raises(ParseError) as error:
        build_result("notes.md", "just some prose that is not a manifest")
    assert "Unsupported input" in str(error.value)


def test_malformed_json_is_rejected() -> None:
    with pytest.raises(ParseError):
        build_result("package.json", '{"dependencies": ')
