"""Small, dependency-free version comparison.

CHAINTRACE must explain *why* a version is affected, so it needs a predictable
comparator rather than an opaque library. It is intentionally tolerant: package
ecosystems disagree about prefixes, epochs and pre-release syntax, and a wrong
answer here would become a wrong security claim.
"""

from __future__ import annotations

import re
from functools import cmp_to_key

_SPLIT = re.compile(r"[.\-+_]")
_NUM = re.compile(r"^(\d+)")


def _tokens(version: str) -> list[tuple[int, str]]:
    raw = (version or "").strip().lower().lstrip("v=")
    # PEP 440 epoch, e.g. 1!2.0
    if "!" in raw:
        raw = raw.split("!", 1)[1]
    tokens: list[tuple[int, str]] = []
    for part in _SPLIT.split(raw):
        if not part:
            continue
        match = _NUM.match(part)
        if match:
            tokens.append((1, str(int(match.group(1))).zfill(9)))
            rest = part[match.end():]
            if rest:
                tokens.append((0, rest))
        else:
            tokens.append((0, part))
    return tokens


def compare(left: str | None, right: str | None) -> int:
    """Return -1, 0 or 1. Missing values sort below any version."""
    if left is None and right is None:
        return 0
    if left is None:
        return -1
    if right is None:
        return 1

    a, b = _tokens(left), _tokens(right)
    for index in range(max(len(a), len(b))):
        if index >= len(a):
            return -_tail_compare(b[index:])
        if index >= len(b):
            return _tail_compare(a[index:])
        if a[index] == b[index]:
            continue
        # numeric tokens sort above textual ones (release > pre-release)
        if a[index][0] != b[index][0]:
            return 1 if a[index][0] > b[index][0] else -1
        return 1 if a[index][1] > b[index][1] else -1
    return 0


def _tail_compare(tokens: list[tuple[int, str]]) -> int:
    """Compare a version against a longer one sharing its prefix.

    ``1.0.0`` vs ``1.0.0-alpha``: the pre-release is *older*, so a textual tail
    makes this side smaller. A numeric zero tail (``1.0`` vs ``1.0.0``) is equal.
    """
    if _is_zero_tail(tokens):
        return 0
    return -1 if tokens[0][0] == 0 else 1


def _is_zero_tail(tokens: list[tuple[int, str]]) -> bool:
    return all(kind == 1 and value.lstrip("0") == "" for kind, value in tokens)


def sort_versions(versions: list[str]) -> list[str]:
    return sorted(versions, key=cmp_to_key(compare))


def is_exact(version: str | None) -> bool:
    if not version:
        return False
    if any(token in version for token in "<>=~^*| "):
        return False
    return bool(_NUM.match(version.strip().lstrip("v=")))


def range_bounds(spec: str) -> tuple[str | None, str | None]:
    """Very small heuristic for declared ranges.

    Returns (low, high) meaning "installed version is somewhere in [low, high)".
    Used only to *label* evidence; exact matching always prefers a lockfile.
    """
    if not spec:
        return None, None
    low: str | None = None
    high: str | None = None
    for chunk in spec.split(","):
        chunk = chunk.strip()
        match = re.match(r"^(\^|~|>=|>|<=|<|=|~=)?\s*v?([0-9][0-9A-Za-z.\-+]*)", chunk)
        if not match:
            continue
        operator, value = match.group(1) or "=", match.group(2)
        if operator in ("^", "~", "~=", ">=", ">", "="):
            if low is None or compare(value, low) > 0:
                low = value
        if operator in ("^", "<=", "<"):
            high = high or value
    return low, high
