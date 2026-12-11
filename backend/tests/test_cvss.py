from __future__ import annotations

import pytest

from app.cvss import base_score, severity_from_label, severity_from_score


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
    ],
)
def test_base_score_matches_cvss_reference(vector: str, expected: float) -> None:
    assert base_score(vector) == expected


def test_non_v3_vectors_return_none() -> None:
    assert base_score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") is None
    assert base_score("") is None


def test_severity_mapping() -> None:
    assert severity_from_score(9.8) == "critical"
    assert severity_from_score(7.0) == "high"
    assert severity_from_score(4.0) == "medium"
    assert severity_from_score(0.1) == "low"
    assert severity_from_score(None) == "unknown"
    assert severity_from_label("MODERATE") == "medium"
    assert severity_from_label("weird") is None
