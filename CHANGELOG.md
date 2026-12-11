# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow SemVer.

## [1.0.0] — 2026-12-11

First complete release.

### Added

- **Malicious-package detection**: OSV `MAL-*` records are surfaced as critical even
  though they carry no CVSS score, with a drawer warning and an explicit affected-range
  label ("exact version(s) listed in the record").

- **Parsers** for `package-lock.json` (v1/v2/v3), `package.json` and `requirements.txt`,
  with direct/transitive/dev classification, depth by BFS and deduplicated edges.
- **OSV correlation**: batched queries, 12-way detail fetch, 24-hour cache, dated offline
  snapshot fallback with visible provenance.
- **Explainable risk model**: five named factors, CVSS v3.0/v3.1 base score computed
  locally from the vector, confidence multiplier, band thresholds.
- **Dependency graph** in the UI (radial depth layout, fan-in sizing, path highlighting,
  node inspection, table alternative) and blast-radius paths in every finding.
- **CycloneDX 1.5 SBOM** export with an internal structural validator.
- **HTML and JSON reports** carrying scope, data source, timestamps and limitations.
- **What-if simulator** comparing a target version against current findings.
- **SELF-GUARD**: dependency audit, secret scan with redaction, configuration checks, test
  evidence and CI presence, each with a timestamp.
- **Session-scoped isolation** without accounts, enforced on reads, deletes and exports.
- **Hardening**: body/character/component caps, rate limiting, concurrency gate, CSP and
  security headers, path-safe SPA routing.
- **UI**: hand-written dark design system (React 19 + Vite, no UI kit), landing page,
  dashboard, scan intake, findings with evidence drawer, graph, SBOM, what-if, reports,
  SELF-GUARD, about/limits; responsive down to phone widths; reduced-motion support.
- **Tests**: 63 backend tests; GitHub Actions pipeline running tests, `pip-audit`,
  `npm audit`, gitleaks and a production build.
- **Docs**: architecture, threat model, security policy, testing notes, README with
  screenshots and deployment steps.

### Known limitations

- Python transitive dependencies are not resolved (requirements files are flat).
- Range-only matches are estimates by design.
- ZIP/repository intake, scheduled scans, accounts and additional ecosystems are planned.
