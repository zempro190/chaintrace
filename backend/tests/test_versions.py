from __future__ import annotations

import pytest

from app.versions import compare, is_exact, range_bounds


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.2.3", "1.2.3", 0),
        ("1.2.3", "1.2.4", -1),
        ("1.10.0", "1.9.9", 1),
        ("2.0.0", "1.99.99", 1),
        ("1.0.0-alpha", "1.0.0", -1),
        ("4.17.15", "4.17.19", -1),
        ("0.21.1", "0.32.0", -1),
        ("v1.2.3", "1.2.3", 0),
        ("3.2.0", "3.2", 0),
        ("3.2.1", "3.2", 1),
    ],
)
def test_compare(left: str, right: str, expected: int) -> None:
    assert compare(left, right) == expected


def test_compare_missing_version_sorts_low() -> None:
    assert compare(None, "1.0.0") == -1
    assert compare("1.0.0", None) == 1
    assert compare(None, None) == 0


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("4.17.15", True),
        ("^4.17.15", False),
        ("~1.2.3", False),
        (">=1.0.0", False),
        ("latest", False),
    ],
)
def test_is_exact(value: str, expected: bool) -> None:
    assert is_exact(value) is expected


def test_range_bounds_reads_lower_bound() -> None:
    low, _high = range_bounds("^4.17.0")
    assert low == "4.17.0"
