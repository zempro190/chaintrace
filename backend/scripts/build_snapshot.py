"""Rebuild the bundled advisory snapshot.

    python scripts/build_snapshot.py

The snapshot is what lets a demo work with no network. It only ever contains
advisories for the fixture packages in ``sample-projects/``, plus OSV's own
timestamps, so it is small and easy to audit.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx  # noqa: E402

from app.config import DATA_DIR, REPO_ROOT, settings  # noqa: E402
from app.parsers import build_result  # noqa: E402

SAMPLE_ROOT = REPO_ROOT / "sample-projects"
EXTRA_PACKAGES = [
    ("npm", "lodash", "4.17.20"),
    ("npm", "express", "4.16.0"),
    ("npm", "left-pad", "1.0.0"),
    ("PyPI", "requests", "2.24.0"),
    ("PyPI", "flask", "2.0.0"),
]


def _trim(payload: dict) -> dict:
    """Keep only the fields the product reads, so the snapshot stays reviewable."""
    keep = (
        "id", "summary", "aliases", "severity", "affected", "database_specific",
        "published", "modified", "references",
    )
    trimmed = {key: payload[key] for key in keep if key in payload}
    trimmed["details"] = str(payload.get("details") or "")[:600]
    trimmed["references"] = [ref for ref in payload.get("references") or [] if isinstance(ref, dict)][:4]
    affected = []
    for entry in payload.get("affected") or []:
        if not isinstance(entry, dict):
            continue
        affected.append(
            {
                "package": entry.get("package"),
                "ranges": entry.get("ranges"),
                "versions": (entry.get("versions") or [])[:40],
            }
        )
    trimmed["affected"] = affected
    return trimmed


def main() -> int:
    components = []
    for folder in sorted(path for path in SAMPLE_ROOT.iterdir() if path.is_dir()):
        meta = folder / "sample.json"
        if not meta.exists():
            continue
        info = json.loads(meta.read_text(encoding="utf-8"))
        target = folder / str(info.get("filename"))
        if not target.exists():
            continue
        parsed = build_result(target.name, target.read_text(encoding="utf-8"))
        components.extend(parsed.components)

    queries = [
        {"package": {"name": c.name.replace("_", "-").lower() if c.ecosystem == "PyPI" else c.name,
                     "ecosystem": c.ecosystem},
         **({"version": c.version} if c.version else {})}
        for c in components
    ]
    queries += [{"package": {"name": name, "ecosystem": eco}, "version": version} for eco, name, version in EXTRA_PACKAGES]

    with httpx.Client(timeout=30, headers={"User-Agent": f"CHAINTRACE/{settings.version}"}) as client:
        response = client.post(f"{settings.osv_base_url}/querybatch", json={"queries": queries})
        response.raise_for_status()
        results = response.json().get("results", [])

        ids: list[str] = []
        for result in results:
            for vuln in result.get("vulns", []):
                if vuln.get("id") and vuln["id"] not in ids:
                    ids.append(vuln["id"])
        print(f"{len(components)} components -> {len(ids)} advisories")

        payloads = []
        for index, advisory_id in enumerate(ids, start=1):
            detail = client.get(f"{settings.osv_base_url}/vulns/{advisory_id}")
            detail.raise_for_status()
            payloads.append(_trim(detail.json()))
            if index % 20 == 0:
                print(f"  fetched {index}/{len(ids)}")

    output = {
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "source": "https://osv.dev",
        "note": "Bundled advisory copy used when api.osv.dev is unreachable. Regenerate with scripts/build_snapshot.py.",
        "vulns": payloads,
    }
    path = DATA_DIR / "osv_snapshot.json"
    path.write_text(json.dumps(output, indent=1, sort_keys=True), encoding="utf-8")
    size_kb = path.stat().st_size / 1024
    print(f"wrote {path} ({len(payloads)} advisories, {size_kb:.0f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
