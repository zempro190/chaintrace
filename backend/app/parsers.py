"""Dependency parsers.

Rules that matter for safety:
* Uploaded content is treated as **data only** — nothing is executed, imported or
  evaluated. JSON is parsed with the stdlib and validated by shape.
* Every parser is bounded (line count, component count, key depth) so a hostile
  file cannot exhaust the worker.
* When only a declared range is available (a manifest without a lockfile) the
  component is marked as such instead of pretending an exact version is known.
"""

from __future__ import annotations

import fnmatch
import io
import json
import re
import zipfile
from dataclasses import dataclass, field

from .config import settings
from .versions import is_exact


class ParseError(ValueError):
    """Raised for input we cannot analyse; the message is user facing."""


@dataclass
class ParsedComponent:
    key: str
    name: str
    version: str | None
    ecosystem: str
    scope: str
    version_source: str
    declared: str | None = None
    depth: int = 1


@dataclass
class ParseResult:
    kind: str
    ecosystem: str
    root_name: str
    components: list[ParsedComponent] = field(default_factory=list)
    edges: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    declared_root_version: str | None = None

    @property
    def component_keys(self) -> list[str]:
        return [component.key for component in self.components]


ROOT_KEY = "root"

_REQUIREMENT_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_EXACT_SPEC = re.compile(r"^===?\s*v?([0-9][^\s,;]*)$")


def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _key(ecosystem: str, name: str, version: str | None) -> str:
    return f"{ecosystem}|{name}@{version or 'unknown'}"


def _finalise(result: ParseResult) -> ParseResult:
    if len(result.components) > settings.max_components:
        result.warnings.append(
            f"Dependency list truncated to {settings.max_components} components (input had more)."
        )
        kept = result.components[: settings.max_components]
        keys = {component.key for component in kept}
        result.components = kept
        result.edges = [(parent, child) for parent, child in result.edges if child in keys]
    return result


# ---------------------------------------------------------------------------
# detection
# ---------------------------------------------------------------------------

_LOCK_NAMES = {"package-lock.json", "npm-shrinkwrap.json"}
_MANIFEST_NAMES = {"package.json"}


def detect_kind(filename: str, text: str) -> tuple[str, str]:
    name = (filename or "").strip().lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if name in _LOCK_NAMES:
        return "npm-lockfile", "npm"
    if name in _MANIFEST_NAMES:
        return "npm-manifest", "npm"
    if name.endswith(".txt") and ("requirement" in name or name in {"reqs.txt", "deps.txt"}):
        return "pip-requirements", "PyPI"
    if name.endswith(".txt") or name in {"requirements", "reqs", "deps"}:
        if _looks_like_requirements(text):
            return "pip-requirements", "PyPI"
    elif name and not name.endswith((".json", ".txt")) and name not in {"pasted", "paste"}:
        # A named file with an unexpected extension must not silently become a scan.
        raise ParseError(
            "Unsupported input: use requirements.txt, package.json or package-lock.json."
        )

    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except ValueError as exc:
            raise ParseError("This file looks like JSON but could not be parsed.") from exc
        if isinstance(payload, dict):
            if "lockfileVersion" in payload or ("packages" in payload and "dependencies" in payload):
                return "npm-lockfile", "npm"
            if any(key in payload for key in ("dependencies", "devDependencies", "peerDependencies")):
                return "npm-manifest", "npm"
        raise ParseError("JSON file did not match a supported format (package.json or package-lock.json).")

    if _looks_like_requirements(text):
        return "pip-requirements", "PyPI"

    raise ParseError(
        "Unsupported input. Upload requirements.txt, package.json or package-lock.json "
        "(or paste its contents)."
    )


def _looks_like_requirements(text: str) -> bool:
    """Prose must not be mistaken for a dependency list."""
    checked = 0
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "git+", "http://", "https://", "file:")):
            continue
        match = _REQUIREMENT_NAME.match(stripped)
        if not match:
            continue
        rest = (match.group(3) or "").strip()
        # A dependency line either pins/constrains a version or is a bare name
        # ending the line. Prose continues with more words, so require that.
        if rest and not rest[:1] in "=<>~!@[;":
            continue
        checked += 1
        if checked >= 2:
            return True
    return False


# ---------------------------------------------------------------------------
# Python requirements
# ---------------------------------------------------------------------------

def parse_requirements(text: str, root_name: str = "Python project") -> ParseResult:
    result = ParseResult(kind="pip-requirements", ecosystem="PyPI", root_name=root_name)
    if text.count("\n") > 40_000:
        raise ParseError("requirements file has too many lines.")

    joined = text.replace("\\\r\n", " ").replace("\\\n", " ")
    seen: dict[str, ParsedComponent] = {}

    for raw in joined.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("-r ", "--requirement", "-c ", "--constraint")):
            result.warnings.append(f"Skipped nested include: {line}")
            continue
        if line.startswith(("-e ", "--editable")):
            result.warnings.append(f"Skipped editable install: {line}")
            continue
        if line.startswith("-"):
            continue

        line = line.split(";", 1)[0].strip()  # drop environment markers
        match = _REQUIREMENT_NAME.match(line)
        if not match:
            result.warnings.append(f"Unrecognised requirement ignored: {line[:60]}")
            continue

        name = match.group(1)
        rest = (match.group(3) or "").strip()
        declared = rest or None

        version: str | None = None
        source = "manifest"
        exact = _EXACT_SPEC.match(rest)
        if exact:
            version = exact.group(1).strip()
            source = "manifest"
        elif rest.startswith("@") and ("://" in rest or "git" in rest):
            result.warnings.append(f"URL dependency has no comparable version: {name}")
            rest = None
            declared = None

        key = _key("PyPI", _norm_pypi(name), version)
        component = ParsedComponent(
            key=key,
            name=name,
            version=version,
            ecosystem="PyPI",
            scope="direct",
            version_source=source,
            declared=declared,
            depth=1,
        )
        if key not in seen:
            seen[key] = component
            result.components.append(component)
            result.edges.append((ROOT_KEY, key))

    if not result.components:
        raise ParseError("No dependencies were found in this requirements file.")

    if any(component.version is None for component in result.components):
        result.warnings.append(
            "Some entries declare a range instead of an exact version; those findings are marked as lower confidence."
        )
    result.warnings.append("Requirements files are flat: transitive dependencies are not listed by pip.")
    return _finalise(result)


# ---------------------------------------------------------------------------
# npm package.json
# ---------------------------------------------------------------------------

_ALLOWED_DEP_FIELDS = (
    ("dependencies", "direct"),
    ("devDependencies", "dev"),
    ("optionalDependencies", "direct"),
    ("peerDependencies", "direct"),
)


def parse_package_json(payload: dict) -> ParseResult:
    root_name = str(payload.get("name") or "npm project")[:120]
    result = ParseResult(
        kind="npm-manifest",
        ecosystem="npm",
        root_name=root_name,
        declared_root_version=str(payload.get("version") or "") or None,
    )
    seen: dict[str, ParsedComponent] = {}

    for field_name, scope in _ALLOWED_DEP_FIELDS:
        deps = payload.get(field_name)
        if not isinstance(deps, dict):
            continue
        for name, spec in list(deps.items())[: settings.max_components]:
            if not isinstance(name, str) or not name:
                continue
            declared = str(spec) if spec is not None else None
            version = declared.strip() if is_exact(declared or "") else None
            key = _key("npm", name.lower(), version)
            if key in seen:
                continue
            seen[key] = ParsedComponent(
                key=key,
                name=name,
                version=version,
                ecosystem="npm",
                scope=scope,
                version_source="manifest",
                declared=declared,
                depth=1,
            )
            result.components.append(seen[key])
            result.edges.append((ROOT_KEY, key))

    if not result.components:
        raise ParseError("package.json contains no dependencies.")

    result.warnings.append(
        "package.json only declares ranges. Upload package-lock.json for exact installed versions."
    )
    return _finalise(result)


# ---------------------------------------------------------------------------
# npm lockfiles (v1 tree, v2/v3 packages map)
# ---------------------------------------------------------------------------

def _is_git_or_url(spec: str) -> bool:
    return spec.startswith(("git", "http", "file:", "link:", "workspace:", "npm:"))


def parse_npm_lock(payload: dict, root_name: str = "npm project") -> ParseResult:
    packages = payload.get("packages")
    if isinstance(packages, dict):
        return _parse_lock_v3(payload, packages)
    deps = payload.get("dependencies")
    if isinstance(deps, dict):
        return _parse_lock_v1(payload, deps)
    raise ParseError("Lockfile did not contain a packages or dependencies map.")


def _parse_lock_v3(payload: dict, packages: dict) -> ParseResult:
    root_entry = packages.get("") if isinstance(packages.get(""), dict) else {}
    root_name = str(root_entry.get("name") or payload.get("name") or "npm project")[:120]
    result = ParseResult(
        kind="npm-lockfile",
        ecosystem="npm",
        root_name=root_name,
        declared_root_version=str(root_entry.get("version") or payload.get("version") or "") or None,
    )

    direct_scopes: dict[str, str] = {}
    for field_name, scope in _ALLOWED_DEP_FIELDS:
        deps = root_entry.get(field_name)
        if isinstance(deps, dict):
            for name in deps:
                direct_scopes.setdefault(str(name).lower(), scope)

    paths: dict[str, dict] = {}
    for path, entry in list(packages.items())[: settings.max_components + 1]:
        if not isinstance(entry, dict) or not path:
            continue
        if entry.get("link"):
            continue
        # The path is authoritative: "node_modules/@scope/pkg" -> "@scope/pkg".
        name = path.rsplit("node_modules/", 1)[-1]
        if not name:
            continue
        paths[path] = {"entry": entry, "name": name, "path": path}

    components: dict[str, ParsedComponent] = {}
    path_to_key: dict[str, str] = {}

    for path, item in paths.items():
        entry = item["entry"]
        name = item["name"]
        version = entry.get("version")
        version = str(version) if version else None
        # A missing version means a workspace/git entry we cannot compare.
        path_to_key[path] = _key("npm", name.lower(), version)
        if path_to_key[path] in components:
            continue
        if entry.get("dev"):
            scope = "dev"
        else:
            scope = direct_scopes.get(name.lower(), "transitive")
        components[path_to_key[path]] = ParsedComponent(
            key=path_to_key[path],
            name=name,
            version=version,
            ecosystem="npm",
            scope=scope,
            version_source="lockfile",
            declared=None,
            depth=99,
        )

    edges: set[tuple[str, str]] = set()
    for path, item in paths.items():
        entry = item["entry"]
        deps = entry.get("dependencies")
        if not isinstance(deps, dict):
            continue
        for dep_name in deps:
            child_path = _resolve_npm_path(path, str(dep_name), packages)
            if child_path and child_path in path_to_key:
                parent_key = path_to_key[path]
                child_key = path_to_key[child_path]
                if parent_key != child_key:
                    edges.add((parent_key, child_key))

    for name in direct_scopes:
        candidate = f"node_modules/{name}"
        if candidate in path_to_key:
            edges.add((ROOT_KEY, path_to_key[candidate]))

    result.components = list(components.values())
    if not result.components:
        raise ParseError("Lockfile contains no resolvable packages.")
    result.edges = list(edges)
    return _finalise(result)


def _resolve_npm_path(entry_path: str, dep_name: str, packages: dict) -> str | None:
    base = entry_path
    while True:
        candidate = f"{base}/node_modules/{dep_name}" if base else f"node_modules/{dep_name}"
        if candidate in packages:
            return candidate
        if not base:
            return None
        cut = base.rfind("/node_modules/")
        base = base[:cut] if cut > 0 else ""


def _parse_lock_v1(payload: dict, deps: dict) -> ParseResult:
    root_name = str(payload.get("name") or "npm project")[:120]
    result = ParseResult(kind="npm-lockfile", ecosystem="npm", root_name=root_name)
    components: dict[str, ParsedComponent] = {}
    edges: set[tuple[str, str]] = set()

    def walk(tree: dict, parent_key: str, depth: int, dev_context: bool) -> None:
        if depth > 60:
            return
        for name, node in list(tree.items())[: settings.max_components]:
            if not isinstance(node, dict):
                continue
            version = node.get("version")
            version = str(version) if version else None
            key = _key("npm", str(name).lower(), version)
            is_dev = bool(node.get("dev")) or dev_context
            if key not in components:
                components[key] = ParsedComponent(
                    key=key,
                    name=str(name),
                    version=version,
                    ecosystem="npm",
                    scope="dev" if is_dev else ("direct" if depth == 0 else "transitive"),
                    version_source="lockfile",
                    depth=depth + 1,
                )
            if parent_key != key:
                edges.add((parent_key, key))
            nested = node.get("dependencies")
            if isinstance(nested, dict):
                walk(nested, key, depth + 1, is_dev)

    walk(deps, ROOT_KEY, 0, False)

    result.components = list(components.values())
    if not result.components:
        raise ParseError("Lockfile contains no resolvable packages.")
    result.edges = list(edges)
    return _finalise(result)


# ---------------------------------------------------------------------------
# public entry point
# ---------------------------------------------------------------------------

def parse_content(filename: str, text: str) -> ParseResult:
    if not text.strip():
        raise ParseError("The uploaded file is empty.")
    if len(text) > settings.max_text_chars:
        raise ParseError("The uploaded file is larger than the supported text limit.")

    kind, _ecosystem = detect_kind(filename, text)

    if kind == "pip-requirements":
        stem = (filename or "project").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        root = stem.rsplit(".", 1)[0] if stem.endswith(".txt") else "Python project"
        return parse_requirements(text, root_name=root or "Python project")

    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise ParseError("This file could not be parsed as JSON.") from exc
    if not isinstance(payload, dict):
        raise ParseError("Expected a JSON object at the top level.")

    if kind == "npm-lockfile":
        return parse_npm_lock(payload)
    return parse_package_json(payload)


def compute_depths(result: ParseResult) -> ParseResult:
    """Breadth-first depth from the project root; unreachable nodes stay deep."""
    children: dict[str, list[str]] = {}
    for parent, child in result.edges:
        children.setdefault(parent, []).append(child)

    depth: dict[str, int] = {ROOT_KEY: 0}
    queue = [ROOT_KEY]
    while queue:
        current = queue.pop(0)
        for child in children.get(current, []):
            if child in depth:
                continue
            depth[child] = depth[current] + 1
            queue.append(child)

    for component in result.components:
        component.depth = depth.get(component.key, 99)
        if component.depth == 1 and component.scope == "transitive":
            component.scope = "direct"
    return result


def build_result(filename: str, text: str) -> ParseResult:
    return compute_depths(parse_content(filename, text))


# ---------------------------------------------------------------------------
# project archives: one .zip containing many manifests
# ---------------------------------------------------------------------------

_ARCHIVE_MANIFEST_NAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "package.json",
}
_ARCHIVE_MANIFEST_SUFFIXES = ("requirements.txt", "requirements-dev.txt", "requirements.in",
                              "dev-requirements.txt", "constraints.txt")


def _archive_member_is_manifest(name: str) -> bool:
    base = name.rsplit("/", 1)[-1].lower()
    if base in _ARCHIVE_MANIFEST_NAMES or base in _ARCHIVE_MANIFEST_SUFFIXES:
        return True
    return base.startswith("requirements") and base.endswith(".txt")


IGNORE_FILE = ".chaintraceignore"


def _ignore_patterns(text: str) -> list[str]:
    patterns: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line.lstrip("./"))
    return patterns[:200]


def _is_ignored(path: str, patterns: list[str]) -> bool:
    """Small, predictable subset of ignore syntax: `dir/`, `**/x`, `*.ext`, exact paths."""
    candidate = path.replace("\\", "/").lstrip("./")
    parts = candidate.split("/")
    for pattern in patterns:
        negate = pattern.startswith("!")
        raw = pattern[1:] if negate else pattern
        if raw.endswith("/"):
            prefix = raw.rstrip("/")
            hit = candidate == prefix or candidate.startswith(prefix + "/") or f"/{prefix}/" in f"/{candidate}/"
            if hit and not negate:
                return True
            continue
        if any(ch in raw for ch in "*?["):
            if fnmatch.fnmatch(candidate, raw) or fnmatch.fnmatch(parts[-1], raw):
                if not negate:
                    return True
            continue
        if candidate == raw or candidate.startswith(raw + "/") or f"/{raw}/" in f"/{candidate}/":
            if not negate:
                return True
    return False


def _reconcile_versions(components: dict[str, "ParsedComponent"]) -> tuple[dict[str, "ParsedComponent"], dict[str, str]]:
    """Fold `name@unknown` manifest entries into the entry that has a resolved version.

    Without this, uploading package.json next to package-lock.json produced two components per
    package: the lockfile one (exact version) and the manifest one (no version), and every
    advisory was attached to the versionless copy, so ranges matched everything.
    """
    groups: dict[tuple[str, str], list[ParsedComponent]] = {}
    for component in components.values():
        groups.setdefault((component.ecosystem, component.name.lower()), []).append(component)

    remap: dict[str, str] = {}
    for group in groups.values():
        resolved = [item for item in group if item.version]
        unresolved = [item for item in group if not item.version]
        if not resolved or not unresolved:
            continue
        target = sorted(resolved, key=lambda item: (item.version_source != "lockfile", item.key))[0]
        for component in unresolved:
            remap[component.key] = target.key
            if component.declared and not target.declared:
                target.declared = component.declared
            target.depth = min(target.depth, component.depth)
            if component.scope == "dev":
                target.scope = "dev"
            elif not target.scope:
                target.scope = component.scope

    for key in remap:
        components.pop(key, None)
    return components, remap


def parse_archive(blob: bytes, archive_name: str = "project.zip") -> ParseResult:
    """Parse every supported manifest inside a .zip and merge the graphs.

    Safety: the archive is never extracted to disk, member count, per-file size and
    total uncompressed size are bounded, and a suspicious expansion ratio is rejected
    before anything is decompressed.
    """
    if not blob:
        raise ParseError("The archive is empty.")

    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as exc:
        raise ParseError("That file is not a valid .zip archive.") from exc

    with archive:
        members = [item for item in archive.infolist() if not item.is_dir()]
        if len(members) > settings.archive_max_members:
            raise ParseError(
                f"Archive has {len(members)} entries; the limit is {settings.archive_max_members}."
            )

        uncompressed = sum(max(0, item.file_size) for item in members)
        if uncompressed > settings.archive_max_uncompressed:
            raise ParseError(
                f"Archive expands to {uncompressed / 1_000_000:.1f} MB; "
                f"the limit is {settings.archive_max_uncompressed / 1_000_000:.0f} MB."
            )
        compressed = sum(max(1, item.compress_size) for item in members)
        if uncompressed > 2_000_000 and uncompressed / compressed > settings.archive_ratio_limit:
            raise ParseError(
                "Archive expands far more than its size suggests (possible zip bomb)."
            )

        ignore_patterns: list[str] = []
        for item in members:
            if item.filename.rsplit("/", 1)[-1] == IGNORE_FILE and item.file_size <= 200_000:
                try:
                    ignore_patterns = _ignore_patterns(archive.read(item).decode("utf-8-sig", errors="replace"))
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    ignore_patterns = []
                break

        manifests = [
            item
            for item in members
            if _archive_member_is_manifest(item.filename) and not _is_ignored(item.filename, ignore_patterns)
        ]
        if not manifests:
            raise ParseError(
                "No supported manifest inside the archive. Include package-lock.json, "
                "package.json or requirements.txt."
            )
        if len(manifests) > settings.archive_max_manifests:
            manifests = manifests[: settings.archive_max_manifests]

        merged = ParseResult(kind="project-archive", ecosystem="mixed", root_name="Project archive")
        components: dict[str, ParsedComponent] = {}
        edges: set[tuple[str, str]] = set()
        scanned: list[str] = []
        ecosystems: set[str] = set()

        for item in manifests:
            if item.file_size > settings.archive_manifest_bytes:
                merged.warnings.append(
                    f"Skipped {item.filename}: larger than "
                    f"{settings.archive_manifest_bytes // 1_000_000} MB."
                )
                continue
            try:
                raw = archive.read(item)
                text = raw.decode("utf-8-sig", errors="strict")
            except (UnicodeDecodeError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
                merged.warnings.append(f"Skipped {item.filename}: could not read it ({type(exc).__name__}).")
                continue

            try:
                part = parse_content(item.filename, text)
            except ParseError as exc:
                merged.warnings.append(f"Skipped {item.filename}: {exc}")
                continue

            scanned.append(item.filename)
            ecosystems.add(part.ecosystem)
            for component in part.components:
                components.setdefault(component.key, component)
            for parent, child in part.edges:
                edges.add((ROOT_KEY, child) if parent == ROOT_KEY else (parent, child))

        if not scanned:
            raise ParseError(
                "No readable manifest was found in the archive "
                "(expected package-lock.json, package.json or requirements.txt)."
            )

        reconciled, remapped = _reconcile_versions(components)
        merged.components = list(reconciled.values())
        if remapped:
            merged.warnings.append(
                f"Merged {len(remapped)} manifest entr"
                + ("y" if len(remapped) == 1 else "ies")
                + " with the version resolved by a lockfile."
            )
        if ignore_patterns:
            merged.warnings.append(
                f"Honoured {IGNORE_FILE}: " + ", ".join(ignore_patterns[:6])
                + ("…" if len(ignore_patterns) > 6 else "")
            )
        unresolved = sum(1 for component in merged.components if not component.version)
        if unresolved:
            merged.warnings.append(
                f"{unresolved} component(s) have no resolved version, so advisory ranges count as "
                "matched with low confidence."
            )
        final_edges = {(parent, remapped.get(child, child)) for parent, child in edges}
        merged.edges = sorted(edge for edge in final_edges if edge[0] != edge[1])
        merged.warnings.append(
            "Scanned " + str(len(scanned)) + " file(s): " + ", ".join(scanned[:12])
            + ("…" if len(scanned) > 12 else "")
        )
        if len(ecosystems) > 1:
            merged.ecosystem = "mixed"
        elif ecosystems:
            merged.ecosystem = next(iter(ecosystems))
        merged.root_name = archive_name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] or "Project archive"
        return _finalise(compute_depths(merged))


def build_any(filename: str, text: str = "", blob: bytes | None = None) -> ParseResult:
    """Entry point used by the API: archive bytes or plain text."""
    if blob is not None:
        return parse_archive(blob, filename)
    return build_result(filename, text)
