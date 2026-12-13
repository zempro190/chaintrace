# Architecture

## Shape of the system

One Python process (FastAPI) serves the JSON API and the built React bundle. A single
SQLite file (or PostgreSQL via `CHAINTRACE_DATABASE_URL`) stores scan evidence.

```
Browser (React 19, Vite)
   │  fetch /api/*  (same origin, session header)
   ▼
FastAPI  ── middleware: body limit → security headers
   │
   ├── api.py            request validation, ownership checks, exports
   ├── services.py       run_scan() orchestration, DTO serialisation, what-if
   ├── parsers.py        untrusted text → components + edges
   ├── advisories.py     OSV querybatch → details → cache/snapshot → hits
   ├── risk.py           hits + graph facts → explainable score
   ├── graphutil.py      BFS paths, fan-in, blast radius
   ├── sbom.py           CycloneDX 1.5 + structural validator
   ├── report.py         self-contained HTML report
   ├── selfguard.py      repo checks for SELF-GUARD
   └── models.py         scan, component, edge, finding, advisory cache
```

## Data flow of one scan

1. **Intake** — multipart upload or JSON body. The body is size-capped before decoding,
   NUL bytes are rejected as binary, and UTF-8 decoding is strict.
2. **Parse** — `build_any()` (or `parse_archive()` for a `.zip`, which merges every manifest
   inside) detects the format (filename first, then content only for
   `.txt`/pasted input), extracts components and graph edges, and computes depth by BFS
   from the project root. Nothing is executed or installed.
3. **Correlate** — `AdvisoryService.lookup()` batches queries to `POST /v1/querybatch`,
   collects advisory ids, fetches details with a 12-way pool, and caches payloads for
   24 hours. If the API is unreachable, a bundled snapshot (dated) is used and the scan
   records `source=snapshot` plus a warning.
4. **Score** — for every (component, advisory) pair, `risk.assess()` produces the 0–100
   priority score and the five factors. Graph facts (fan-in, top-level reachability,
   shortest path) come from `graphutil`.
5. **Plan** — `remediation.plan()` turns each finding into ordered steps from facts already
   held (ecosystem, installed version, first fixed release, direct/transitive, path). It is
   derived at read time, so it never goes stale relative to the evidence.
6. **Persist** — scan, components, edges and findings are written in one transaction.
   Findings are ranked; the top 1,500 are kept if a scan is enormous.
7. **Read** — `serialise_scan()` rebuilds the DTO from stored rows, so a report is always
   reproducible from the record it belongs to.

## Data model

```
scans ──< components
      ──< edges     (parent_key → child_key, both text keys)
      ──< findings  (component_key, advisory_id, factors JSON)
advisory_cache (advisory_id → OSV payload, fetched_at)
self_checks    (SELF-GUARD result history)
```

Component identity is `ecosystem|name@version` (e.g. `npm|lodash@4.17.15`). The same
version of the same package is one node, which is what you want for blast-radius
reasoning; different versions are different nodes.

`session_id` is a random id held in the browser. It gives object-level isolation without
accounts: `GET /api/scans/{id}` and all exports compare it before returning rows. Rows
flagged `is_demo` are shared and read-only.

## Risk model

```
raw   = severity_points + role_points + blast_points + fix_points
score = round(min(100, raw * (0.55 + 0.45 * confidence)), 1)
```

- `severity_points = 5.5 × CVSS v3 base score`, computed from the vector in `cvss.py`
  (v3.0 and v3.1 formulas, `_roundup` per spec). Missing vector → fall back to the
  source's severity label, mapped to a representative score.
- `role_points`: direct 16, transitive 7, dev 6.
- `blast_points = min(14, 3.2 × dependents)`, where dependents counts distinct packages
  that depend on the node (project root excluded).
- `fix_points`: 9 when no fixed release is published, 0 otherwise.
- `confidence`: 0.95 lockfile exact, 0.80 manifest exact, 0.45 range-only.

Project exposure = worst finding score + `min(12, 1.5 × (n − 1))`, i.e. one critical is
critical, but many problems compound slightly.

Band thresholds: ≥70 critical, ≥50 high, ≥30 medium, ≥15 low, otherwise info.

## Decisions worth defending

**Single service instead of split frontend/API.** One URL means no CORS preflight, no
second cold start, and no "frontend is up but API is asleep" demo failure. The cost is
that the API process also serves static assets, which is fine at this scale.

**No accounts, session-scoped isolation.** Authentication would add a login screen between
a recruiter and the demo. A browser-held session id still demonstrates object-level
authorization (tested) and can be replaced by real auth without touching the scan domain.

**Synchronous scans.** A scan is 0.5–7 s (first run uncached, then cache-fast). A job queue
would add Redis, workers and polling UI for no user-visible gain at this size. Limits and
a concurrency gate prevent abuse.

**Snapshot fallback instead of hard failure.** A demo that breaks on bad Wi-Fi is worse
than a demo that says "using a snapshot from <date>". The fallback is visible in the UI,
never silent.

**Deterministic explanations instead of an LLM.** A finding's explanation is arithmetic
over published facts. No hallucination risk, no API key, no cost — and it is testable.

## Extension points

- **New ecosystem** — add a parser returning `ParseResult` (components + edges) and a
  detection branch in `detect_kind`; everything downstream works unchanged.
- **New data source** — implement a `lookup(components) -> (hits, meta)` adapter with the
  same shape as `AdvisoryService`.
- **New export** — build from `serialise_scan()`; the SBOM and reports already prove the
  pattern.
- **Background jobs** — `run_scan()` is a pure function over a DB session, so moving it
  into a worker is a matter of calling it from a task instead of the request.
