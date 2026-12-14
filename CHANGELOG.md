# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow SemVer.

## [1.2.4] — 2026-12-13

### Changed

- **Scan throttling is per visitor, not per address.** Twenty people behind one office or
  CGNAT line shared a single 12/min bucket and got 429s; a 20-user, 40-scan run now completes
  with zero failures. The address keeps a wider outer ceiling (40/min, 600/h) so rotating
  session ids still cannot flood the service, and 429s carry `Retry-After`.

- **Session cookies are now signed with a random per-install key** (`.admin-session`,
  created on first use, git-ignored). Deriving it from the password hash meant every copy
  of a build shared it: a cookie from one install unlocked another at the same URL, and
  anyone holding the shipped hash could forge one.
- **`.env` is read at startup** (no dependency, real environment variables still win), so a
  distributed build can ship the owner credentials as a hash plus the TOTP secret and keep the
  console reserved without ever shipping the password.
- Typing `code.bat` again no longer prints a bogus code when the secret lives in `.env`:
  `totp.load_secret()` now resolves through settings.
- **Upload cap raised from 8 MB to 50 MB**, with the guards scaled to match: request body
  51 MB, text manifests 16 M characters, 20,000 zip members, 400 MB uncompressed, 8 MB per
  manifest, 200 manifests. The request-body middleware now derives its limit from the upload
  cap instead of the text cap, which is what silently rejected large zips before.

## [1.2.3] — 2026-12-13

### Added

- **Two-step verification (TOTP) for the owner console**, implemented with the standard library
  only (RFC 6238, SHA-1, 6 digits, 30 s), so Google Authenticator, Authy, 1Password, Bitwarden
  and iOS Passwords all work. Enable it in **Settings → Two-step verification**: the panel shows
  a base32 setup key (and the `otpauth://` URI), then asks for one code to confirm — nothing is
  activated before a code proves the phone is synced.
- The secret is stored in a git-ignored `.admin-totp.txt` (or `CHAINTRACE_ADMIN_TOTP_SECRET`), so
  enabling needs no restart; turning it off requires a current code, so a stolen session alone
  cannot weaken the login.
- Code drift of ±30 s is accepted; an older code stops working once a newer window is used.
- The owner audit gained a **second factor** check (pass with TOTP, warn without): 17 checks now.
- Login throttling and the generic error message cover the code field too — a wrong code costs
  an attempt and does not reveal that the password was right.
- 6 new tests (122 total), including the RFC 6238 vectors.

## [1.2.2] — 2026-12-13

### Fixed

- **Duplicate components when a manifest and a lockfile are uploaded together.** A
  `package.json` shipped next to `package-lock.json` produced two entries per package — one
  with the resolved version and one with no version — and every advisory was attached to the
  versionless copy, so ranges matched everything. React 19.3.1 was reported vulnerable to a
  2013 React XSS because of this. Manifest entries now fold into the resolved entry and keep
  their declared range and dev scope. Scanning this repository's own release zip went from
  **373 findings to 0**, and the same bug would have inflated any monorepo scan.

### Added

- **`.chaintraceignore`**: put it at the archive root to exclude paths from a project scan
  (`vendor/`, `**/*.min.js`, `!keep.js`). The repository ships one that skips the demo
  fixtures, so CHAINTRACE scoring itself reports only its real dependencies.
- **`docs/HARDENING.md`**: every layer that is actually implemented, the Cloudflare recipe
  (TLS, HSTS, bot fight, rate limiting, cache bypass for `/api` and `/admin`), the Render
  environment, verification commands, and the gaps that are still open.
- **`render.yaml`**: one-click Render blueprint with a generated owner password.
- **`/.well-known/security.txt`** (RFC 9116) with contact and 180-day expiry.
- Hardening headers: `Cross-Origin-Resource-Policy`, `X-Permitted-Cross-Domain-Policies`,
  `object-src 'none'` in the CSP, and `upgrade-insecure-requests` on HTTPS.

### Changed

- The login form no longer leaks the owner id through response time: the scrypt step runs
  even when the username is wrong (a ~80 ms difference was measurable), with a test that
  asserts the work always happens.
- Client identity for throttling now prefers `CF-Connecting-IP` and the closest hop of
  `X-Forwarded-For`, so a spoofed header cannot rotate rate-limit buckets.

## [1.2.1] — 2026-12-13

### Changed

- **Owner id + password** instead of a bare key: the console now asks for a username
  (`CHAINTRACE_ADMIN_USER`, default `rana`) and the key, compared in constant time with a
  single generic error, so a wrong username and a wrong password look identical.
- **One active device**: a new sign-in invalidates the previous session token, so a copied
  cookie stops working the moment the owner logs in again (`CHAINTRACE_ADMIN_SINGLE_SESSION`).
- **Optional address allowlist** (`CHAINTRACE_ADMIN_IPS`): when set, the console answers
  `403` from any other client, before credentials are even checked.
- `start.bat` / `start.sh` now print the owner id next to the generated password and keep
  both in the git-ignored key file.

## [1.2.0] — 2026-12-13

### Added

- **Owner console at `/admin`** — a private, unlinked panel with three jobs: see every scan
  from every session, curate advisories, and audit the running service.
- **Authentication without defaults**: scrypt-hashed key (no fallback password), HMAC-signed
  HttpOnly `SameSite=Strict` session cookie, 5-attempt lockout, `X-ChainTrace-Admin` header
  required for writes, `401`/`503` instead of "probably fine".
- **Curated advisory feed** (`CT-…`): add private findings OSV cannot know about, with range
  specs (`<2.1.0`, `>=1.0,<1.4.2`, `*`), severity, CVSS, fix version and references; merged
  into scans with the same scoring, fix plans and evidence rules; JSON import/export.
- **Live security audit**: 16 checks that call the running service and assert the threat
  model — headers, admin auth, token integrity, header guard, login throttle, cookie flags,
  session isolation, upload limits, unknown file types, injection attempts, rate limiting,
  output escaping, transport, repository secrets, dependency audit, key strength.
- `start.bat` / `start.sh` generate a random admin key once, store it in the git-ignored
  `.admin-key.txt`, and print the console URL.
- 23 new tests (105 total) covering auth, throttling, cookie flags, curated CRUD, validation,
  import/export, curated findings inside a scan, admin inventory, audit output, key hygiene.

## [1.1.0] — 2026-12-11

### Added

- **Whole-project archives.** A `.zip` upload is parsed in memory: every `package-lock.json`,
  `package.json` and `requirements*.txt` inside is parsed and merged into one dependency
  graph. Bounded by entry count (4,000), per-manifest size (4 MB), manifests per archive (40),
  total uncompressed size (60 MB) and a compression-ratio guard against zip bombs. Nothing is
  extracted to disk and nothing is executed.
- **Remediation plans.** Every finding now carries an ordered plan — upgrade, override,
  contain, or remove — with the exact command, an effort estimate (`low`/`medium`/`high`) and
  a caveat when the recommendation is weaker (range-only match, no published fix, malicious
  release). Rendered in the evidence drawer with per-step copy buttons.
- **Larger limits.** 8 MB upload (was 1 MB), 6,000 components (was 4,000), 2,000 findings
  (was 1,500), and the advisory-detail cap raised from 220 to 700 so large projects are not
  silently truncated.
- 15 new tests (82 total): archive merging, dedupe, zip-bomb and entry limits, unreadable
  members, remediation shapes for direct/transitive/no-fix/malicious/PyPI cases, and a
  zip-upload API test.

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
