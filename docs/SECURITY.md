# Threat model and incident runbook

Read this before exposing an instance to the internet. It is written for the person who owns
the deployment, not for a compliance auditor.

## What an attacker can reach

| Surface | Reachable? | Notes |
| --- | --- | --- |
| Public pages, `/api/scans` | yes, anonymously | Any visitor can scan a lockfile. No account needed. |
| `/api/admin/*` | yes, but gated | Owner id + scrypt password + TOTP, 5 attempts / 15 min per address, single active device, optional IP allowlist, `noindex` |
| Static frontend | yes | Content-hashed files, strict CSP, no inline JS |
| SQLite/Postgres file | only on the host | Not served by the app |
| `.env`, `.admin-key.txt`, `.admin-totp.txt`, `.admin-session` | only on the host | Not served; `.gitignore`d |

The realistic goals of an attacker are (a) reach the console, (b) poison a curated advisory
so a scan lies, (c) pull a denial of service, (d) read other visitors' scans.

## Controls in place

- scrypt password hash, constant-time compare, identical work for unknown usernames
- TOTP second factor with a replay guard and ±30 s drift window
- Session cookie: `HttpOnly`, `SameSite=Strict`, signed with a **random per-install** key
  (`.admin-session`), 8 h, invalidated by the next login and on every restart of the nonce set
- CSRF: custom header required on every mutation **and** an `Origin` check (two locks)
- Body caps: 50 MB per request, 256 KB for console JSON; archive member, size and manifest limits
- Rate limits per visitor (12/min) with a wider per-address ceiling (40/min), `Retry-After`
- Filenames reduced to a safe basename (no `../`, no control characters), 120-char cap
- Stored text escaped in the HTML report and rendered as text by React
- CSP without `unsafe-inline` for scripts, `frame-ancestors 'none'`, HSTS behind TLS
- 17 checks in the live self-audit (`/app/selfguard`) that actually probe the running service
- Internal errors return a reference id, never a stack trace

## Accepted gaps (deliberate, documented)

1. **No accounts.** Session ids live in `localStorage`, so a visitor who loses the id loses
   their list; anyone with a scan's UUID link can open it. Scans are not secrets.
2. **The address is the session for anonymous use.** With proxies trusted, `CF-Connecting-IP`
   or the last `X-Forwarded-For` hop is used; a misconfigured proxy collapses the ceiling.
3. **Local filesystem trust.** Whoever has the folder can edit `.env` or delete it and set a
   new password on the next start. Physically local access is game over by design.
4. **In-process limiters.** Counters are per worker; run one worker, or move to Redis with more.

## Incident runbook

Order matters. Stop the bleeding, then investigate, then restore.

### 1. Contain (under 2 minutes)

```bat
:: stop the service
Ctrl+C in the CHAINTRACE window
```

If it is hosted, take it offline: Render → **Suspend**, or remove `CHAINTRACE_ADMIN_IPS`
reachability at the firewall/CDN.

### 2. Revoke every credential

| What | How |
| --- | --- |
| Sessions | stop the server, delete `.admin-session` (or `backend/.admin-session`) — every cookie dies |
| Password | `cd backend && .venv\Scripts\python -m app.hashkey` (or reuse the launcher), put the new `scrypt$…` value in `CHAINTRACE_ADMIN_KEY_HASH`, remove `CHAINTRACE_ADMIN_KEY` |
| 2FA | if the authenticator may be compromised: delete `.admin-totp.txt`, clear `CHAINTRACE_ADMIN_TOTP_SECRET`, sign in, re-enrol |
| Anything pasted elsewhere | rotate the OSV/GitHub/Render tokens you configured |

### 3. Preserve evidence before you clean

```bat
cd backend
.venv\Scripts\python -c "import sqlite3; sqlite3.connect('chaintrace.db').execute(\"VACUUM INTO 'incident.db'\")"
```

Keep `incident.db`, a copy of `.env` **without** values you later rotate, and the server log
window. The audit log in `/admin → Audit` already records logins, failures and mutations.

### 4. Investigate

- `/admin → Scans`: unexpected project names, huge scans, scans from an address you do not know
- Audit tab: failed logins, first success, mutations to the curated feed
- Curated advisories: an injected row can make a vulnerable package look clean, and it is
  merged into **every** scan of that package
- `.env` diff and file timestamps

### 5. Restore and verify

Start it again, then confirm with the self-audit (`/app/selfguard`, all 17 checks) and a
self-scan of this repository (expect 0 findings). Rotate anything that was reachable from the
compromised session.

### 6. Write it down

Add an entry to `CHANGELOG.md` under **Security** with the date, the class of issue and what
changed. If the fix is in code, this repo's history is the record.

## Hardening checklist for a public instance

- [ ] `CHAINTRACE_ADMIN_IPS` limited to your own addresses where possible
- [ ] `CHAINTRACE_TRUST_PROXY=1` only behind a proxy you control, and the proxy overwrites
      `X-Forwarded-For` / `CF-Connecting-IP`
- [ ] TOTP enabled before the URL is shared anywhere
- [ ] `CHAINTRACE_ADMIN_SESSION_HOURS=2` or lower on a public URL
- [ ] Postgres instead of SQLite; back up before upgrades
- [ ] One worker (the in-process limiters are per worker)
- [ ] Check `/app/selfguard` after every deploy
