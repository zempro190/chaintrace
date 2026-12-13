# Deploying CHAINTRACE

From this folder to a public URL that anyone can open, using free accounts only.

The app is **one service**: FastAPI serves the API *and* the built React bundle. There is
no separate frontend host, no CORS setup and no database server to install.

---

## 0. What you need

| Item | Cost | Notes |
| --- | --- | --- |
| GitHub account | Free | hosts the code, runs the tests |
| Render account | Free | hosts the app (sleeps after 15 min idle) |
| Render PostgreSQL (optional) | Free tier | only if you want scans to survive redeploys |
| A terminal | — | any; the commands below work in PowerShell, cmd and bash |

Replace `YOUR-USERNAME` everywhere it appears with your GitHub username.

---

## 1. Put the code on GitHub

### 1.1 Create the empty repository

1. Go to <https://github.com/new>.
2. **Repository name:** `chaintrace`
3. **Visibility:** Public (recruiters must be able to open it; a private repo is fine but
   the demo link is what matters).
4. Do **not** tick "Add a README", "Add .gitignore" or "Choose a license" — this folder
   already has all three, and an initialised repo causes a merge conflict on first push.
5. Click **Create repository**.

### 1.2 Connect your local folder and push

```bash
cd C:\Users\Rana\Projects\chaintrace
git remote add origin https://github.com/YOUR-USERNAME/chaintrace.git
git push -u origin main
```

A browser window may open for GitHub sign-in (Git Credential Manager). Sign in once; the
token is stored and later pushes need no password.

If push is rejected with `support for password authentication was removed`, create a
**Personal Access Token** (GitHub → Settings → Developer settings → Tokens (classic) →
Generate new token → scope `repo`) and use it as the password when prompted.

### 1.3 Check what you just published

- **Actions** tab: the `ci` workflow runs automatically — `pytest` (67 tests), `pip-audit`,
  `npm audit`, gitleaks and a production build. All green = the code you claim is verified.
- **Code** tab: `README.md` renders with screenshots.
- Confirm nothing sensitive is there: `.env` is git-ignored, `.env.example` is the template.

### 1.4 Finish the repo presentation (2 minutes)

1. Replace the badge placeholder in `README.md` (`YOUR-USERNAME`) and push.
2. Repo → **About** (gear icon): description
   `Explainable software supply-chain risk intelligence — parses your lockfile, correlates OSV advisories, scores priority with visible evidence.`
   and **Topics**: `supply-chain-security` `software-composition-analysis` `sbom`
   `cyclonedx` `osv` `fastapi` `react` `security-tools` `dependency-analysis`.
3. Paste the live URL into the **Website** field once Render is up.

---

## 2. Deploy on Render (free)

1. <https://render.com> → sign in with GitHub → **New +** → **Web Service**.
2. Connect the `chaintrace` repository.
3. Fill the form exactly:

   | Field | Value |
   | --- | --- |
   | Name | `chaintrace` |
   | Region | closest to you (e.g. Singapore / Frankfurt) |
   | Branch | `main` |
   | Root Directory | `backend` |
   | Runtime | Python 3 |
   | Build Command | `pip install -r requirements.txt && cd ../frontend && npm install && npm run build && cd ../backend` |
   | Start Command | `uvicorn app.main:app --host 0.0.0.0 --port $PORT` |
   | Instance Type | Free |
   | Health Check Path | `/api/health` |

4. **Environment variables** (optional but recommended):

   | Key | Value |
   | --- | --- |
   | `CHAINTRACE_ENV` | `production` |
   | `CHAINTRACE_DATABASE_URL` | `postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME` |

   Without `CHAINTRACE_DATABASE_URL` the app uses SQLite inside the container, which is
   wiped on every deploy and restart. Fine for a demo; use Postgres if you want scans to
   persist. Create it with **New +** → **Postgres** → copy the *External* connection
   string, and change `postgresql://` to `postgresql+psycopg://`.

5. **Create Web Service**. First build takes about 3–5 minutes (Python deps + npm build).
6. When the log says `Uvicorn running on http://0.0.0.0:10000`, open the URL Render shows.
   If the root 404s, append `/app`.

### Free-tier behaviour to know

- The service sleeps after ~15 minutes of inactivity; the first visit afterwards takes
  ~30 seconds to wake. Open the URL yourself before pasting it anywhere.
- 512 MB RAM, shared CPU — enough for this app; the scan limits exist partly because of it.
- Render redeploys automatically on every `git push` to `main`.

---

## 3. Verify the deployment

```bash
curl https://YOUR-APP.onrender.com/api/health
curl https://YOUR-APP.onrender.com/api/meta
```

Then in the browser:

1. Landing page loads with styling (if it is unstyled, the build step failed — check logs).
2. `/app` shows the seeded demo scans (they are created on first start).
3. Run a scan, open a finding, open the graph, download the SBOM and the HTML report.
4. `/app/selfguard` — dependency audit should pass; "Test suite" reads the CI artifact, so
   on a fresh deploy it may say "not run". That is intentional honesty, not a bug.

---

## 3a. Shipping a runnable build (GitHub Releases)

The repository needs Node once to build the UI. If you want people to run CHAINTRACE with
only Python, attach a zip that already contains `frontend/dist`:

1. Zip the project with `node_modules`, `.venv`, `.git` and `*.db` excluded, and add
   `START-HERE.txt` at the root (this repository ships the exact text in the release notes
   of v1.2.1).
2. GitHub → **Releases** → **Draft a new release** → tag `v1.2.1` → attach the zip →
   publish.
3. Link the release in the README under the badges: `Download the ready-to-run zip`.

Users unzip it, double-click `start.bat`, and the UI is already built — the first run only
installs Python packages. The console prints their owner id and generated admin password.

## 4. Updating later

```bash
git add -A
git commit -m "feat: ..."
git push
```

Render rebuilds and redeploys automatically; CI runs in parallel. If a build fails, the
previous version keeps serving — Render only switches after a successful build.

---

## 5. Common failures

| Symptom | Cause | Fix |
| --- | --- | --- |
| `ModuleNotFoundError: app` | Root Directory wrong | set it to `backend` |
| Build fails at `npm: not found` | Node not on the build image | keep the build command exactly as above; Render's Python image ships Node |
| `Application failed to respond` | Start command not binding `$PORT` | use `--port $PORT`, host `0.0.0.0` |
| 404 on `/app` deep links | SPA fallback missing | it is in `app/main.py`; redeploy the current code |
| Scans vanish after a deploy | SQLite inside the container | attach Postgres via `CHAINTRACE_DATABASE_URL` |
| First request times out | free instance waking up | retry after 30 s |
| `relation "scans" does not exist` | tables not created | restart the service once; tables are created on startup |

---

## 6. Why not GitHub Pages?

Pages only serves static files. CHAINTRACE has a Python backend (parsers, OSV lookups,
scoring), so it needs a process — Render, Fly.io, Railway or any VPS. GitHub Pages would
only host the shell of the UI.
