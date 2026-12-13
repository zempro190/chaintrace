from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from app.parsers import ParseError, parse_archive

ROOT = Path(__file__).resolve().parents[2]
LOCK = (ROOT / "sample-projects" / "acme-web" / "package-lock.json").read_text(encoding="utf-8")
REQS = (ROOT / "sample-projects" / "data-pipeline" / "requirements.txt").read_text(encoding="utf-8")


def _zip(files: dict[str, str | bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def test_archive_merges_every_manifest() -> None:
    blob = _zip(
        {
            "app/package-lock.json": LOCK,
            "app/package.json": json.dumps({"name": "acme-web", "version": "1.0.0"}),
            "services/api/requirements.txt": REQS,
            "README.md": "# not a manifest",
            "app/src/index.js": "console.log('ignored');",
        }
    )
    result = parse_archive(blob, "acme.zip")

    assert result.kind == "project-archive"
    names = {component.name for component in result.components}
    assert "lodash" in names and "django" in names
    ecosystems = {component.ecosystem for component in result.components}
    assert ecosystems == {"npm", "PyPI"}
    assert result.edges, "graph edges must survive the merge"
    assert any("Scanned" in warning for warning in result.warnings)
    # root-side edges from every manifest all hang off the single project root
    assert any(parent == "root" for parent, _ in result.edges)


def test_archive_deduplicates_the_same_component() -> None:
    blob = _zip({"a/package-lock.json": LOCK, "b/package-lock.json": LOCK})
    result = parse_archive(blob)
    keys = [component.key for component in result.components]
    assert len(keys) == len(set(keys))


def test_archive_without_manifest_is_rejected() -> None:
    with pytest.raises(ParseError, match="No supported manifest"):
        parse_archive(_zip({"src/main.py": "print('hi')"}))


def test_archive_that_is_not_a_zip_is_rejected() -> None:
    with pytest.raises(ParseError, match="not a valid .zip"):
        parse_archive(b"definitely not a zip")


def test_archive_bomb_ratio_is_rejected(monkeypatch) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "archive_ratio_limit", 5)
    monkeypatch.setattr(settings, "archive_max_uncompressed", 200_000_000)
    bomb = _zip({"requirements.txt": REQS, "pad.txt": "0" * 3_000_000})
    with pytest.raises(ParseError, match="possible zip bomb"):
        parse_archive(bomb)


def test_archive_member_limit_is_enforced(monkeypatch) -> None:
    from app.config import settings

    monkeypatch.setattr(settings, "archive_max_members", 3)
    with pytest.raises(ParseError, match="entries"):
        parse_archive(_zip({f"f{i}.txt": "x" for i in range(5)}))


def test_unreadable_manifest_is_skipped_with_a_warning() -> None:
    blob = _zip({"requirements.txt": REQS, "package.json": b"\xff\xfe\x00broken"})
    result = parse_archive(blob)
    assert any("package.json" in warning for warning in result.warnings)
    assert result.components
