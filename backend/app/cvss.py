"""CVSS v3.0 / v3.1 base-score calculation.

Advisory feeds publish a vector string, not a number. Computing the score here
means the severity shown in the UI is derived from evidence we can print next to
it, and it is capped at what the vector actually says.
"""

from __future__ import annotations

import math

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}

_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(value: float) -> float:
    integer = int(value * 100000)
    return math.ceil(integer / 10000.0) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    parts: dict[str, str] = {}
    for chunk in (vector or "").split("/"):
        if ":" in chunk:
            key, value = chunk.split(":", 1)
            parts[key.strip().upper()] = value.strip().upper()
    return parts


def base_score(vector: str) -> float | None:
    """Return 0.0-10.0, or None when the vector is not CVSS v3."""
    if not vector or "CVSS:3" not in vector.upper():
        return None
    metrics = parse_vector(vector)
    try:
        av = _WEIGHTS["AV"][metrics["AV"]]
        ac = _WEIGHTS["AC"][metrics["AC"]]
        ui = _WEIGHTS["UI"][metrics["UI"]]
        scope_changed = metrics.get("S", "U") == "C"
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        c = _WEIGHTS["C"][metrics["C"]]
        i = _WEIGHTS["I"][metrics["I"]]
        a = _WEIGHTS["A"][metrics["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


_LABEL_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
    "NONE": "info",
}


def severity_from_label(label: str | None) -> str | None:
    if not label:
        return None
    return _LABEL_MAP.get(label.strip().upper())


_SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}


def severity_rank(label: str) -> int:
    return _SEVERITY_ORDER.get(label, 0)
