<div align="center">

# CHAINTRACE

**Your lockfile already knows what will page you at 3 a.m.**

Drop in a lockfile or a project archive. Every finding comes back traced to the exact pinned
version, the dependency path that drags it in, five named risk factors, and a fix you can
defend in a review — not a wall of CVE rows you still have to interpret yourself.

[![CI](https://github.com/zempro190/chaintrace/actions/workflows/ci.yml/badge.svg)](https://github.com/zempro190/chaintrace/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB)](backend/pyproject.toml)
[![React](https://img.shields.io/badge/react-19-61DAFB)](frontend/package.json)
[![Tests](https://img.shields.io/badge/tests-138%20passing-35e3c2)](backend/tests)
[![Docker](https://img.shields.io/badge/docker-compose%20up-2496ED)](docker-compose.yml)
[![License](https://img.shields.io/badge/license-MIT-35e3c2)](LICENSE)
[![Security policy](https://img.shields.io/badge/security-policy-35e3c2)](SECURITY.md)

![CHAINTRACE overview](docs/screenshots/02-overview.png)

**Self-hosted · no account · no client data leaves your machine except the package names it
must look up · one process, two files**

</div>

```bash
docker compose up --build      # → http://127.0.0.1:8000
```

| Question a scanner leaves you with | What CHAINTRACE shows instead |
| --- | --- |
| "Is that even my version?" | Lockfile-exact matches; declared ranges are labelled *lower confidence* |
| "How bad is it **here**?" | Reachability, direct/transitive, dev/production, fan-in — printed as five factors |
| "Where does it come from?" | The shortest dependency path from your project to the vulnerable release |
| "What do I do now?" | Ordered fix plan with an effort estimate, plus a what-if upgrade simulation |

New here? → **[Install](#install)** · **[How a scan works](#how-a-scan-works)** ·
**[Security model](#security-model)** · **[API](#api)**

---

**It scans itself clean.** Upload this repository's release zip and the result is
**67 dependencies, 0 findings** — the demo fixtures are excluded by the `.chaintraceignore`
shipped in the repo. (Before v1.2.2 the same zip reported 373 findings, because a manifest
shipped next to its lockfile produced duplicate versionless components. That bug is fixed,
with a regression test.)

## Why this exists

Every modern project ships a tree of third-party packages. A scanner that prints 300 CVE rows is not useful — you still have to answer four questions yourself:

1. **Is this really my version?** (lockfile exact, or just a declared range?)
2. **How bad is it *here*?** (severity, but also direct vs transitive, dev vs production)
3. **Where does the risk travel?** (which top-level package pulls it in)
4. **What is the safe next step?** (is there a fix, and does upgrading actually help?)

CHAINTRACE is built around those four questions. The product is not "more findings"; it is **findings you can defend in a review**.

---

## What it does

| Capability | Detail |
| --- | --- |
| **Dependency parsing** | `package-lock.json` (v1/v2/v3), `package.json`, `requirements.txt` — direct, dev and transitive packages with real graph edges |
| **Whole-project archives** | Drop a `.zip` of the repository: every supported manifest inside is parsed and merged into one dependency graph |
| **Fix plans** | Each finding carries an ordered, copy-pasteable remediation plan (upgrade, override, contain, remove) with an effort estimate |
| **Advisory correlation** | Exact-version queries against the OSV API, with a 24-hour cache and a dated offline snapshot fallback |
| **Malicious packages** | OSV `MAL-*` records are reported as **critical**: they publish no CVSS, and "this release is malware" outranks any score |
| **Explainable risk** | 0–100 priority score built from five named, printable factors (see below) |
| **Dependency graph** | Radial layout by depth, fan-in aware, click a node for its advisories, table view for accessibility |
| **Blast radius** | Shortest path from your project to the vulnerable version, plus how many packages depend on it |
| **CycloneDX SBOM** | CycloneDX 1.5 export with internal validation of every `bom-ref` and dependency target |
| **Reports** | Self-contained HTML report and JSON export with scope, data source, timestamps and limitations |
| **What-if upgrades** | Simulate a target version and see resolved / remaining / newly introduced advisories |
| **SELF-GUARD** | The app audits its own dependencies, secrets, configuration, test run and CI pipeline — with evidence |
| **`.chaintraceignore`** | Drop it in the project root to exclude fixtures and vendored code from a scan, so real numbers stay real |
| **Owner console** | Separate `/admin` area: all sessions, curated advisories, live audit, 2FA, session and limit controls — see [the security model](#security-model) |

### Feature detail

**Exact evidence, labelled confidence.** A lockfile pins versions, so a match is exact. A bare
manifest only declares a range, and CHAINTRACE says so instead of pretending precision it does
not have. Each finding records which of the two it came from.

**Five printable risk factors.** Reachability, directness, environment, fan-in and fix
availability are combined into a 0–100 priority. The number is always followed by the factors,
so anyone can argue with it.

**Blast radius as a path.** Instead of "lodash is vulnerable", you get
`app → charts-sdk → request-utils → lodash@4.17.15`, with the number of packages that depend
on it. That path is what makes a review conversation concrete.

**What-if upgrades.** Simulate `4.17.15 → 4.17.21` and see resolved, remaining and newly
introduced advisories *before* touching the lockfile — the difference between a guess and a plan.

**CycloneDX 1.5 SBOM.** Export the graph with internally validated `bom-ref`s and dependency
targets, ready for the next tool in the chain.

**SELF-GUARD.** The app audits itself: dependency advisories, secret patterns, configuration,
the test run and the CI pipeline. A security tool that cannot show its own homework is a sales
pitch.

**Malicious packages outrank CVEs.** OSV `MAL-*` records carry no CVSS, and "this release is
malware" is still reported as **critical**.

### Screens

| Evidence panel | Dependency graph |
| --- | --- |
| ![Findings and evidence](docs/screenshots/03-findings-evidence.png) | ![Dependency graph](docs/screenshots/04-dependency-graph.png) |

| Landing | SELF-GUARD |
| --- | --- |
| ![Landing page](docs/screenshots/01-landing.png) | ![SELF-GUARD](docs/screenshots/05-selfguard.png) |

| Owner console | Security audit |
| --- | --- |
| ![Owner console](docs/screenshots/12-admin-overview.png) | ![Security audit](docs/screenshots/13-admin-audit.png) |

| Scanning its own release zip: 67 dependencies, 0 findings |
| --- |
| ![Clean self-scan](docs/screenshots/15-clean-self-scan.png) |

| Two-step verification for the owner console |
| --- |
| ![Two-step verification](docs/screenshots/17-admin-2fa.png) |

---

## Install

Pick whichever matches your machine. There is no sign-up, no telemetry and no cloud account;
the service binds to `127.0.0.1` by default.

### 1 · Docker — one command

```bash
git clone https://github.com/zempro190/chaintrace && cd chaintrace
docker compose up --build
```

Then open **<http://127.0.0.1:8000>**. Data lives in the `chaintrace-data` volume. There is
no default password, so the console stays closed until you pass `CHAINTRACE_ADMIN_KEY`
(or a hash) — see [the console section](#owner-console).

### 2 · Release zip — no Node, no Docker

1. Grab the zip from the repository's **Releases** page (the interface is pre-built).
2. Unzip it anywhere, then run `start.bat` (Windows) or `./start.sh` (macOS/Linux).
3. Only **Python 3.12+** is needed. The launchers create the virtualenv and install into it.

### 3 · From source

Requirements: **Python 3.12+**, plus **Node.js 20+** so the interface can be built. Both
start scripts do that step for you.

**Windows** — double-click **`start.bat`**. First run takes about 2 minutes (virtualenv,
dependencies, UI build); every later run is ready in seconds. The browser opens when the
server answers. Stop it by closing the *CHAINTRACE server* window.

**macOS / Linux** — one command:

```bash
./start.sh
```

### Manual (any OS)

No virtualenv activation needed — call the interpreter directly:

```bash
cd backend
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt   # macOS/Linux: .venv/bin/python
cd ../frontend && npm install && npm run build && cd ../backend
.venv/Scripts/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** — API docs at **/api/docs**.

### Two-terminal development (hot reload)

```bash
# terminal 1 — API, reloads on save
cd backend && .venv/Scripts/python -m uvicorn app.main:app --reload --port 8000

# terminal 2 — Vite dev server, reloads the UI on save (proxies /api to :8000)
cd frontend && npm run dev
```

Vite serves on <http://127.0.0.1:5173>; there is no CORS configuration and no second
origin to remember. Use the Vite URL while editing UI, `:8000` when showing the product.

### If something goes wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| `This site can't be reached` | Browser opened before the server finished | Wait 3–5 s and refresh |
| `[Errno 10048] address already in use` | Port 8000 taken (often a previous run) | Close the old *CHAINTRACE server* window, or start on another port: add `--port 8001` |
| `Python 3.12+ was not found` | Python not on PATH | Reinstall from python.org with *Add python.exe to PATH* ticked |
| `Node.js 20+ was not found` | Node missing or a stale terminal | Install the LTS from nodejs.org, then open a **new** window |
| `npm` is not recognised | Same stale PATH | `start.bat` falls back to `C:\Program Files\nodejs`; otherwise reopen the terminal |
| PowerShell blocks activation | Execution policy | Skip activation and use `.venv\Scripts\python` directly (as above) |
| UI looks unstyled after an update | Stale cached bundle | `Ctrl+F5`; rebuild with `cd frontend && npm run build` |
| Numbers differ from the screenshots | Live OSV data changes daily | Expected — that is the point of a live scanner |
| Demo scans missing / "snapshot" warning | No internet on first run | Scans still run from the bundled snapshot; the UI shows its date |

### Where your data lives

- SQLite database: `backend/chaintrace.db` (delete it to reset all scans; demo scans are
  re-seeded on the next start).
- Nothing else is written outside the project folder; `.venv`, `node_modules`, `dist` and
  the database are all git-ignored.

### Try it in 15 seconds

1. Open **New scan**.
2. Click the **acme-web** sample (real 2021 npm lockfile, 22 packages).
3. Open any finding → read the five risk factors, the dependency path and the fixed version.
4. Switch to **Dependency graph**, click a red node, then toggle **What-if** and simulate the suggested upgrade.

---

## How a scan works

```
manifest/lockfile
      │  parsers.py  (data only — nothing is executed)
      ▼
dependency tree + edges + depth + declared ranges
      │  advisories.py  (OSV querybatch → advisory details → cache)
      ▼
matching advisories per component (exact or range-based, with confidence)
      │  risk.py + graphutil.py
      ▼
priority score + blast radius + dependency path
      │
      ├── findings table + evidence drawer
      ├── CycloneDX SBOM + HTML/JSON report
      └── what-if simulator
```

Everything a scan shows is stored with the scan, so a report always reproduces the exact result it came from.

### Data freshness and coverage

- **Every scan queries OSV live.** Queries are not cached, so an advisory published an
  hour ago is found by the next scan; only advisory *detail payloads* are cached (24 h) to
  keep repeat scans fast. Each scan records `source` (`live` / `cache` / `snapshot`) and
  the fetch timestamp, and the UI shows both.
- **Same-day detection, verified.** A scan on 2026-12-11 found `GHSA-h8xp-g5cq-35xw`
  (braintrust, npm) and `GHSA-8q4p-mhxr-fq83` (@tinyhttp/res, npm), both published the
  same day, with correct fixed versions; three same-day `bracex` (PyPI) advisories were
  found on the Python path too.
- **What OSV covers:** GitHub Security Advisories, PyPA, npm, RustSec, Go, OSS-Fuzz,
  Debian/Ubuntu/Alpine, and the malicious-package feed (`MAL-*`). That is the same
  dataset the major commercial scanners correlate against — but it is *open-source*
  advisories only, and an advisory that no upstream publishes cannot be invented.

---

## The risk score

```
raw   = severity + dependency_role + blast_radius + fix_gap
score = min(100, raw × confidence_multiplier)
```

| Factor | Points | Why |
| --- | --- | --- |
| Advisory severity | 0 – 55 | CVSS v3 base score (computed locally from the vector) × 5.5 |
| Dependency role | 6 – 16 | Direct dependencies weigh more than transitive or dev-only ones |
| Blast radius | 0 – 14 | How many packages depend on it, and whether a top-level path reaches it |
| Fix availability | 0 – 9 | No published fix increases priority; an available upgrade lowers it |
| Evidence multiplier | × 0.55 – 1.0 | Exact lockfile version scores full; a declared range is discounted |

Individual *advisory* severity and the *priority* score are deliberately separate: severity comes from the vendor's CVSS vector, priority is what CHAINTRACE recommends you look at first. Both are displayed, neither replaces the other.

---

## Supported inputs and limits

| Input | Ecosystem | Evidence quality |
| --- | --- | --- |
| `package-lock.json` / `npm-shrinkwrap.json` | npm | Exact versions + full transitive tree |
| `package.json` | npm | Declared ranges only — lower confidence |
| `requirements.txt` | PyPI | Pinned versions exact; ranges lower confidence; flat list |
| `.zip` of a project | mixed | Every manifest inside is parsed and merged; entry count, size and expansion ratio are bounded |

Defaults (all environment-overridable): **50 MB** upload, **6,000** components, **2,000** findings,
**700** advisory details per scan, 40 manifests per archive, 12 scans/minute, 120 scans/hour,
3 concurrent scans.

**Not supported yet:** repository URLs, Poetry/pnpm/yarn, Maven/Go/Cargo, transitive Python
resolution.

---

## Security model

Full threat model, accepted gaps and incident runbook: [`docs/SECURITY.md`](docs/SECURITY.md)
· reporting policy: [`SECURITY.md`](SECURITY.md) · controls vs gaps: [`docs/HARDENING.md`](docs/HARDENING.md)

CHAINTRACE receives untrusted files, so it is designed as if they were hostile:

- **Nothing uploaded is executed** — parsed as data only (stdlib JSON + bounded regex, no `eval`, no installs, no imports).
- **Bounded parsing** — size, line, component and advisory caps on every path.
- **Session isolation** — scans are scoped to a browser-held session id; reads and exports re-check ownership (object-level authorization tested).
- **Abuse control** — sliding-window rate limit per visitor session, a wider ceiling per address
  (many people behind one office/CGNAT line), `Retry-After` on every 429, and a global concurrency gate.
- **Strict response headers** — CSP, `nosniff`, `DENY` framing, referrer and permissions policies, HSTS behind TLS.
- **Secrets hygiene** — no keys required at all; `.env` is ignored and SELF-GUARD scans the repo for credential patterns (values are redacted in the UI).
- **Continuous checks** — CI runs tests, `pip-audit`, `npm audit` and gitleaks on every push.

The honest claim: a clean scan is **evidence, not proof**. See [`docs/SECURITY.md`](docs/SECURITY.md),
the formal [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and [`docs/HARDENING.md`](docs/HARDENING.md)
for the layer-by-layer controls (plus a Cloudflare recipe and the gaps that are still open).

---

## Owner console

A private panel at **`/admin`**, not linked from the public navigation and marked
`noindex`. It exists for three jobs:

1. **See everything** — every scan from every session, deletes, counts, the 7-day trend.
2. **Curate advisories** — add findings OSV will never know about (internal SDK, vendor
   mail, withdrawn advisory, private fix). They merge into scans as `CT-…` findings with
   the same scoring, fix plans and evidence rules; import/export keeps them portable.
3. **Audit the running service** — 16 live checks (headers, admin auth, token integrity,
   session isolation, upload limits, injection attempts, rate limiting, output escaping,
   cookie flags, repository secrets, dependency audit), each with evidence.

**It is never open by default.** No key configured → the panel reports *unconfigured* and
every admin route answers `503`; there is no fallback password.

**Sign-in is an owner id plus a password.** `start.bat` / `start.sh` generate the password
once, save it to the git-ignored `.admin-key.txt`, and print both values:

```
Owner console: http://127.0.0.1:8000/admin
Owner id     : rana
Password     : <32 random characters>
```

```bash
# what the launchers do, if you prefer to set it yourself
python -c "import secrets;print(secrets.token_urlsafe(24))"
CHAINTRACE_ADMIN_USER=rana
CHAINTRACE_ADMIN_KEY="<that value>"     # or CHAINTRACE_ADMIN_KEY_HASH=scrypt$...
```

| Protection | Detail |
| --- | --- |
| Key storage | scrypt (N=16384, r=8, p=1) with per-key salt; plain env keys are hashed at startup, never logged |
| Session | HMAC-SHA256 signed token, 8 h expiry, HttpOnly, `SameSite=Strict`, `Secure` over TLS |
| Identity | owner id + password, both compared in constant time; a wrong id and a wrong password give the same error |
| Login throttle | 5 failures per client → 15 minute lockout, generic errors, no hints |
| One device | a new sign-in invalidates the previous session token (`CHAINTRACE_ADMIN_SINGLE_SESSION`) |
| Second factor | optional TOTP (Google Authenticator, Authy, 1Password…) enabled from the console, no restart, no dependency |
| Reserved build | the distributable ships only the password **hash** plus the TOTP secret in `.env`, so a downloaded copy keeps `/admin` closed to everyone but the owner |
| Address allowlist | optional `CHAINTRACE_ADMIN_IPS` — other addresses get `403` before credentials are checked |
| Write guard | state-changing routes also require `X-ChainTrace-Admin: 1` |
| Exposure | `/admin` is not in the nav, `X-Robots-Tag: noindex`, and the API answers `401` without a session |

Honest boundary: this is **one strong factor**, not immunity. Anyone holding the key (or
shell access to the host) is the owner. Add passkeys/2FA if you need two factors.

## SELF-GUARD

A security product that does not check itself is a red flag. SELF-GUARD runs real checks against this checkout:

| Check | What it proves |
| --- | --- |
| Dependency audit | Parses `backend/requirements.txt` and `frontend/package-lock.json`, correlates them with OSV |
| Secret scan | Regex scan of the source with redacted evidence lines |
| Configuration | `.gitignore`, CSP middleware, rate limits, lockfile presence |
| Test suite | Reads `.test-status.json` written by the last `pytest` run — or says "not run" |
| CI pipeline | Confirms the workflow exists and lists what it runs |

Statuses are `pass` / `warn` / `fail` / `not run`. A missing test run is never silently green.

---

## Testing

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -q
```

138 tests covering parser correctness (including a v1 lockfile and malformed input), CVSS math, risk-score determinism, SBOM validation, authorization between sessions, upload limits, and the SELF-GUARD checks. See [`docs/TESTING.md`](docs/TESTING.md).

---

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Liveness + version |
| `GET` | `/api/meta` | Supported inputs, limits, data source |
| `GET` | `/api/overview` | Dashboard aggregates for the session |
| `POST` | `/api/scans` | Create a scan (multipart file or JSON `{filename, content}`) |
| `GET` | `/api/scans` | List scans (session + demo) |
| `GET` | `/api/scans/{id}` | Full scan: components, findings, graph |
| `DELETE` | `/api/scans/{id}` | Delete an owned scan |
| `POST` | `/api/scans/{id}/what-if` | Simulate a version change |
| `GET` | `/api/scans/{id}/sbom` | CycloneDX 1.5 JSON |
| `GET` | `/api/scans/{id}/report.json` | Machine-readable report |
| `GET` | `/api/scans/{id}/report.html` | Printable report |
| `GET` | `/api/selfguard` | Run or read SELF-GUARD |
| `POST` | `/api/admin/login` | Exchange the admin key for a signed, HttpOnly session |
| `GET` | `/api/admin/overview` | Owner view: all sessions, counts, curated feed |
| `GET/POST/PUT/DELETE` | `/api/admin/advisories` | Curated advisory feed (merged into scans) |
| `GET` | `/api/admin/audit` | Live security audit of the running service |
| `POST` | `/api/admin/logout` | Clear the admin session |
| `GET` | `/api/samples` | Bundled sample projects |

Interactive docs: `/api/docs`.

---

## Deploy

The app is a single service: FastAPI serves the built React bundle, so there is one URL and
no CORS. `render.yaml` is a one-click blueprint (the owner password is generated by Render).
Full runbook: [`docs/DEPLOY.md`](docs/DEPLOY.md), hardening: [`docs/HARDENING.md`](docs/HARDENING.md).

**GitHub**

```bash
git remote add origin https://github.com/zempro190/chaintrace.git
git push -u origin main
```

Create the repository **empty** (no README, no licence) so the first push does not conflict,
then replace `zempro190` in this file and set the repo description, topics and website.

**Render (free tier)** — New Web Service → connect the repo:

| Field | Value |
| --- | --- |
| Root directory | `backend` |
| Build command | `pip install -r requirements.txt && cd ../frontend && npm install && npm run build && cd ../backend` |
| Start command | `uvicorn app.main:app --host 0.0.0.0 --port $PORT` |
| Health check path | `/api/health` |

Optional: a Render PostgreSQL instance plus `CHAINTRACE_DATABASE_URL`
(`postgresql+psycopg://…`) so scans survive redeploys; SQLite is the default and is wiped
on each deploy.

Free instances sleep after ~15 minutes of inactivity — open the URL once before sharing it,
or record a 40-second demo video.

## Limitations and roadmap

Honest list, not a wish list:

- Python `requirements.txt` is flat: transitive packages are invisible, so the graph is a star for PyPI.
- A `.zip` merges manifests; it does not invent edges between them, and non-manifest files
  (licences, source) are not read.
- Range-only matches (`^4.17.0`, `>=2.0`) carry lower confidence by design.
- Severity depends on the advisory publishing a CVSS v3 vector; otherwise the source label is used.
- `what-if` assumes no other package pins a different version.
- Advisory details are cached for 24 h, so a record *modified* by upstream (for example a
  widened affected range) can lag by up to a day; brand-new advisories are never delayed.
- No reachability analysis: a finding means the vulnerable version is installed, not that
  the vulnerable code path is called.
- Python `requirements.txt` is flat, so transitive packages are not checked.
- Offline snapshot fallback contains only the packages it was built from; when it is used,
  the UI says so and shows its date.
- No accounts yet — one browser session owns its scans.
- No background jobs: scans run in the request and are capped by time and size.

Planned: repository URLs with worker isolation, scheduled re-scans with advisory diffs, accounts/teams, licence and secret analysis inside scanned projects, more ecosystems.

---

## Project structure

```
chaintrace/
├─ backend/
│  ├─ app/
│  │  ├─ api.py            # routes, request validation, exports
│  │  ├─ advisories.py     # OSV client, cache, offline snapshot, matching
│  │  ├─ cvss.py           # CVSS v3 base score from the vector
│  │  ├─ parsers.py        # npm + PyPI parsing, graph construction
│  │  ├─ risk.py           # five-factor explainable scoring
│  │  ├─ graphutil.py      # paths, fan-in, blast radius
│  │  ├─ sbom.py           # CycloneDX 1.5 + validator
│  │  ├─ report.py         # HTML report renderer
│  │  ├─ selfguard.py      # SELF-GUARD checks
│  │  ├─ services.py       # scan orchestration + serialisation
│  │  ├─ middleware.py     # security headers, body limits
│  │  ├─ ratelimit.py      # sliding window + concurrency gate
│  │  └─ main.py           # app wiring, SPA serving
│  ├─ data/osv_snapshot.json
│  ├─ scripts/build_snapshot.py
│  ├─ tests/
│  └─ requirements*.txt
├─ frontend/
│  └─ src/                 # React 19 + Vite, custom design system (no UI kit)
├─ sample-projects/        # harmless fixtures used by the demo and tests
├─ docs/                   # architecture, threat model, security, testing
└─ .github/workflows/ci.yml
```

---

## Author

**RANA PRIKESHAT** — designed and built end to end: parsers, risk model, API, interface,
tests, threat model and deployment.

If you found this useful, a star or a note about what you would break first is welcome.

---

## Licence

MIT © 2026 RANA PRIKESHAT — see [`LICENSE`](LICENSE).

**A clean scan is evidence, not proof.** CHAINTRACE reports what its parsers, the OSV dataset and its scoring rules detect at the recorded time.
