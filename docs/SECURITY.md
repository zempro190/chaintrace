# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Reporting a vulnerability

Open a **private security advisory** on GitHub (Security → Advisories → New draft), or
email the maintainer listed in the repository profile. Please include:

- what you did, what happened, and what you expected;
- the smallest input that reproduces it (a manifest snippet is usually enough);
- whether it affects availability, confidentiality, or the correctness of a score.

You can expect an acknowledgement within a few days. There is no bug bounty.

## What this project claims

CHAINTRACE is developed with a documented threat model
([`THREAT_MODEL.md`](THREAT_MODEL.md)), layered input validation, session-scoped
authorization, automated tests and continuous checks (tests, `pip-audit`, `npm audit`,
gitleaks, SELF-GUARD).

## What it does **not** claim

- It does **not** claim to be invulnerable. No software is.
- A clean scan does **not** prove a project is safe. It reports what its parsers, the OSV
  dataset and its scoring rules detected at the recorded time.
- Findings are **not** a substitute for review. Range-based matches are estimates and are
  labelled as such.
- The bundled OSV snapshot can be stale; its date is always shown when it is used.

## Handling of untrusted input

- Uploaded files are treated as data. They are never executed, imported, installed or
  used to build a filesystem path.
- Size, character, line, component and advisory counts are capped before work begins.
- Uploaded content is parsed in memory and **not** stored; only component names, versions,
  findings and their provenance are persisted so a report can be reproduced.

## Secrets

The application needs **no API keys**. Configuration is environment-driven and `.env` is
git-ignored. SELF-GUARD scans this repository for credential patterns and redacts the
matched value in its evidence lines; gitleaks runs on every push in CI.

## Deployment checklist

- [ ] Serve over HTTPS (host-provided TLS) so HSTS is emitted.
- [ ] Set `CHAINTRACE_DATABASE_URL` to a least-privilege database user.
- [ ] Keep the default rate limits unless you have a reason to raise them.
- [ ] Do not enable `--reload` in production.
- [ ] Review the CI session before making the repository public (no secrets, no private
      sample projects).
