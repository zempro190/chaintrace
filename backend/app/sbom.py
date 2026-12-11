"""CycloneDX 1.5 export.

The SBOM is generated from the exact component list that produced the findings,
so the inventory and the evidence can never drift apart.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from .config import settings

_SAFE = "/"


def purl(ecosystem: str, name: str, version: str | None) -> str:
    kind = "pypi" if ecosystem == "PyPI" else "npm"
    namespace, _, bare = name.partition("/") if name.startswith("@") else ("", "", name)
    encoded = quote(bare, safe=_SAFE)
    if namespace:
        encoded = f"{quote(namespace, safe='')}/{encoded}"
    base = f"pkg:{kind}/{encoded}"
    return f"{base}@{quote(version, safe=_SAFE)}" if version else base


def build_sbom(*, scan_id: str, project_name: str, project_version: str | None,
               components: list[dict], edges: list[dict], findings: list[dict],
               created_at: str | None = None) -> dict:
    now = created_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    bom_refs: dict[str, str] = {}

    bom_components = []
    for component in components:
        ref = purl(component["ecosystem"], component["name"], component.get("version"))
        bom_refs[component["key"]] = ref
        entry = {
            "type": "library",
            "bom-ref": ref,
            "name": component["name"],
            "group": component["ecosystem"],
            "properties": [
                {"name": "chaintrace:scope", "value": component.get("scope", "direct")},
                {"name": "chaintrace:depth", "value": str(component.get("depth", 1))},
                {"name": "chaintrace:version-source", "value": component.get("version_source", "lockfile")},
            ],
        }
        if component.get("version"):
            entry["version"] = component["version"]
        bom_components.append(entry)

    dependencies = []
    grouped: dict[str, list[str]] = {}
    for edge in edges:
        parent = bom_refs.get(edge["source"], edge["source"])
        child = bom_refs.get(edge["target"], edge["target"])
        grouped.setdefault(parent, []).append(child)
    if grouped:
        dependencies = [{"ref": key, "dependsOn": sorted(set(value))} for key, value in grouped.items()]

    vulnerabilities = []
    for finding in findings:
        ref = bom_refs.get(finding["component_key"])
        if not ref:
            continue
        vector = finding.get("cvss_vector") or ""
        rating: dict = {"method": "CVSSv31" if vector.startswith("CVSS:3.1") else "CVSSv3"}
        if finding.get("cvss_score") is not None:
            rating["score"] = finding["cvss_score"]
        rating["severity"] = finding.get("severity_label", "unknown")
        if vector:
            rating["vector"] = vector
        vulnerabilities.append(
            {
                "bom-ref": f"{ref}#{finding['advisory_id']}",
                "id": finding["advisory_id"],
                "source": {"name": "OSV", "url": finding.get("url") or "https://osv.dev/"},
                "ratings": [rating],
                "description": finding.get("summary", "")[:512],
                "affects": [{"ref": ref, "versions": [{"range": finding.get("affected_range") or "*"}]}],
            }
        )

    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, scan_id)}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": settings.app_name,
                        "version": settings.version,
                        "purl": f"pkg:generic/chaintrace@{settings.version}",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "root",
                "name": project_name,
                **({"version": project_version} if project_version else {}),
            },
            "properties": [
                {"name": "chaintrace:scan-id", "value": scan_id},
                {"name": "chaintrace:component-count", "value": str(len(bom_components))},
            ],
        },
        "components": bom_components,
    }
    if dependencies:
        bom["dependencies"] = dependencies
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom


def validate_sbom(bom: dict) -> list[str]:
    """Structural self-check used by tests and by the export endpoint."""
    problems: list[str] = []
    if bom.get("bomFormat") != "CycloneDX":
        problems.append("bomFormat must be CycloneDX")
    if not str(bom.get("specVersion", "")).startswith("1."):
        problems.append("specVersion missing")
    refs = [component.get("bom-ref") for component in bom.get("components", [])]
    if len(refs) != len(set(refs)):
        problems.append("duplicate bom-ref values")
    for component in bom.get("components", []):
        if not component.get("name"):
            problems.append("component without a name")
        if not str(component.get("bom-ref", "")).startswith("pkg:"):
            problems.append(f"invalid purl for {component.get('name')}")
    known = set(refs) | {"root"}
    for dependency in bom.get("dependencies", []):
        if dependency.get("ref") not in known:
            problems.append(f"dependency ref not in components: {dependency.get('ref')}")
        for child in dependency.get("dependsOn", []):
            if child not in known:
                problems.append(f"dependsOn target missing: {child}")
    return problems
