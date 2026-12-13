# Testing

```bash
cd backend
python -m venv .venv && .venv\Scripts\activate     # macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
```

82 tests, no network required. The suite pins its own SQLite file, disables demo seeding
and replaces the OSV client with a deterministic fake, so results never depend on the
internet or on advisory data changing.

## What is covered

| Area | Tests | What is verified |
| --- | --- | --- |
| Version comparison | `test_versions.py` | Numeric vs pre-release ordering, `v` prefix, missing values, range parsing |
| CVSS math | `test_cvss.py` | Four reference vectors produce the published base scores (9.8, 7.5, 6.1, 1.8) |
| Parsers | `test_parsers.py` | requirements markers/extras/comments, package.json scopes, lockfile v3 graph and depth, lockfile v1 nesting, content-based detection, unsupported and malformed input |
| Risk model | `test_risk.py` | Determinism, direct > transitive, missing fix raises priority, blast radius, confidence discount, band thresholds, project aggregation |
| SBOM | `test_sbom.py` | purl encoding (including `@scope/pkg`), structural validity, advisories without CVSS, broken reference detection |
| API | `test_api.py` | Health/meta, scan creation, session isolation, object-level authorization on all exports, what-if, multipart upload, 413/415/422 paths, delete, overview aggregates, security headers |
| Project archives | `test_archive.py` | Merges every manifest in a zip, dedupes components, rejects non-archives, zip bombs, too many entries, unreadable members |
| Remediation plans | `test_remediation.py` | Direct upgrade, PyPI command shape, transitive parent vs override, no-fix containment, malicious removal, range-only caveat, dev scope |
| SELF-GUARD | `test_selfguard.py` | Secret scan detects and redacts, config checks emit evidence, all five checks are returned |

## Fixtures

`sample-projects/acme-web/package-lock.json` (22 packages, depths 1–4, real 2021-era
versions) and `sample-projects/data-pipeline/requirements.txt` (10 pinned packages). They
are used by the demo seeder, the API tests and the snapshot builder — the same input
produces the same demo you see in the UI.

## Evidence produced

- `backend/.test-status.json` is written at the end of every run and read by the
  SELF-GUARD **Test suite** card (git-ignored; a fresh clone honestly reports "not run").
- CI uploads the same file as an artifact.

## Known gaps

- No browser-level end-to-end tests (the UI is exercised manually; Playwright would be the
  next step).
- Advisory-matching tests use a fake service; live OSV behaviour is covered by the demo
  seed and SELF-GUARD dependency audit, not by unit tests.
- No load testing yet: concurrency is enforced by a semaphore, but throughput under
  sustained load is unmeasured.
- Coverage is not gated; the meaningful assertions matter more than a percentage.
