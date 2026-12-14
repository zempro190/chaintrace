# Security policy

CHAINTRACE is a security tool, so it is fair to hold it to a security standard.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.2.x | ✅ |
| < 1.2 | ❌ (upgrade) |

## Reporting a vulnerability

Open a **private** report with GitHub Security Advisories:
`https://github.com/YOUR-USERNAME/chaintrace/security/advisories/new`

Please include: the version, the request or input that triggers it, and what you expected.
A proof of concept beats a description. Do **not** open a public issue first for anything
that grants access, executes code, or leaks data.

| Stage | Target |
| --- | --- |
| First reply | 72 hours |
| Triage + severity | 7 days |
| Fix for high/critical | 14 days, with credit in `CHANGELOG.md` unless you prefer otherwise |

No bug bounty; credit and a place in the changelog are what is on offer. Audience is a
single owner on a local machine or one small hosted instance, so scope is judged against
that, not against a multi-tenant SaaS.

## What counts

- Auth bypass on `/api/admin/*`, session or cookie forgery, 2FA bypass or replay
- Reaching the owner console from a non-allowlisted address
- Server-side request forgery, path traversal, SQL injection, template injection
- Denial of service that survives the documented limits (50 MB upload, 20 000 archive
  members, 400 MB uncompressed, per-visitor rate limits)
- Stored XSS in a scan name, filename, package name or advisory field
- Supply-chain problems in this repo's own dependencies

## Out of scope

- Findings that need local filesystem write access (see `docs/HARDENING.md` — those are
  documented as accepted gaps)
- Anything on an instance with a default or shared password
- OSV data being wrong or stale; report that to OSV upstream
- Self-XSS, clickjacking on pages that set `X-Frame-Options: DENY` anyway

## If you are running it right now

`docs/SECURITY.md` has the threat model and an incident runbook: what to do first, what to
rotate, what to keep for forensics.
