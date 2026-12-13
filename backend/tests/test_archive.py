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




DEMO_LOCK = """{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo", "dependencies": {"react": "^19.3.1", "vite": "^8.4.2"}},
    "node_modules/react": {"version": "19.3.1"},
    "node_modules/vite": {"version": "8.4.2", "dev": true}
  }
}"""

DEMO_MANIFEST = """{
  "name": "demo",
  "dependencies": {"react": "^19.3.1"},
  "devDependencies": {"vite": "^8.4.2"}
}"""


def _demo() -> bytes:
    return _zip({"pkg/package.json": DEMO_MANIFEST, "pkg/package-lock.json": DEMO_LOCK})


def test_manifest_entries_fold_into_the_lockfile_version():
    from app import parsers

    result = parsers.parse_archive(_demo(), "app.zip")
    versions = {(component.name, component.version) for component in result.components}
    # One entry per package, carrying the resolved version -- not a duplicate "unknown".
    assert ("react", "19.3.1") in versions
    assert ("vite", "8.4.2") in versions
    assert not [component for component in result.components if not component.version]
    assert len(result.components) == 2
    assert any("Merged 2 manifest entries" in warning for warning in result.warnings)


def test_manifest_declaration_survives_the_merge():
    from app import parsers

    result = parsers.parse_archive(_demo(), "app.zip")
    react = next(component for component in result.components if component.name == "react")
    assert react.declared == "^19.3.1"
    assert react.scope == "direct"
    vite = next(component for component in result.components if component.name == "vite")
    assert vite.scope == "dev"


def test_chaintraceignore_skips_fixture_folders():
    from app import parsers

    blob = _zip({
        ".chaintraceignore": "# fixtures\nsample-projects/\n",
        "app/package-lock.json": DEMO_LOCK,
        "sample-projects/old/package-lock.json": DEMO_LOCK.replace("19.3.1", "16.0.0"),
    })
    result = parsers.parse_archive(blob, "app.zip")
    assert all(component.version != "16.0.0" for component in result.components)
    assert any(".chaintraceignore" in warning for warning in result.warnings)


def test_ignore_patterns_support_globs():
    from app import parsers

    patterns = parsers._ignore_patterns("vendor/\n*.min.js\n!keep.js\n")
    assert parsers._is_ignored("a/vendor/x/package-lock.json", patterns)
    assert parsers._is_ignored("a/b/bundle.min.js", patterns)
    assert not parsers._is_ignored("a/b/package-lock.json", patterns)
