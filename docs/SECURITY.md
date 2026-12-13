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

## Owner console (admin) security

- **No default credentials.** Without `CHAINTRACE_ADMIN_KEY` (or the pre-hashed
  `CHAINTRACE_ADMIN_KEY_HASH`) the panel is inert: it reports itself unconfigured and the
  admin API answers `503`. There is no fallback password to guess.
- **Key at rest.** scrypt (N=16384, r=8, p=1, 32-byte output, per-key salt). Plain keys are
  hashed once at startup in memory; hosts should inject the hash instead.
- **Sessions.** Stateless HMAC-SHA256 tokens (`exp`, `iat`, nonce) in an `HttpOnly`,
  `SameSite=Strict` cookie that gains `Secure` over TLS. No session table to leak.
- **Identity.** An owner id plus a password. Both are compared with `hmac.compare_digest`;
  a wrong id and a wrong password produce the same message, so nothing is learned by
  probing the form.
- **Brute force.** Five failed attempts per client within ten minutes lock that client for
  fifteen minutes; comparison is constant-time and the error never distinguishes causes.
### Brute-force maths

The launcher generates a 24-byte password: **32 characters from a 64-symbol alphabet
(2^192)**. Each attempt also costs ~50 ms of scrypt on the server, and a client gets five
attempts per fifteen minutes, so ~480 attempts per day per address.

| Attacker | Attempts per second | Time to try every 32-character password |
| --- | --- | --- |
| One address with the lockout | 0.005 | ~4×10^52 years |
| 10,000 addresses, no lockout | 500 | ~4×10^47 years |
| A million GPUs at 10^9 guesses/s | 10^9 | ~2×10^41 years |

Brute force is not the risk; a **short, reused or phished password** is. If you set
`CHAINTRACE_ADMIN_KEY` by hand, use 16+ random characters, and turn on 2FA wherever the
password is stored (the Render / Cloudflare dashboard).

- **Second factor.** Optional TOTP (RFC 6238: SHA-1, 6 digits, 30 s) on top of the password,
  enabled from the console in about a minute with no restart. The secret lives in a git-ignored
  `.admin-totp.txt`; a wrong code costs an attempt and yields the same error as a wrong password.
  Turning the factor off requires a current code. Losing the phone means deleting that file and
  restarting — the one deliberate recovery path.
- **One device.** A new sign-in replaces the active session nonce, so an old cookie stops
  working immediately. `CHAINTRACE_ADMIN_SINGLE_SESSION=0` relaxes this if you need
  multiple devices.
- **Address allowlist.** `CHAINTRACE_ADMIN_IPS="203.0.113.10,198.51.100.7"` closes the
  console to every other address before credentials are checked (`403`). Useful on a public
  deployment; leave empty to allow any address that holds the credentials. Behind a proxy,
  `X-Forwarded-For` is trusted because `CHAINTRACE_TRUST_PROXY` defaults to on — set it to
  `0` if your proxy does not overwrite that header.
- **CSRF.** `SameSite=Strict` plus a required `X-ChainTrace-Admin: 1` header on writes.
- **Discovery.** `/admin` is absent from the public navigation, sends `X-Robots-Tag:
  noindex, nofollow`, and every admin route returns `401` without a valid session.
- **Least privilege.** The panel reads and curates; it cannot change environment
  configuration or run arbitrary code.

Residual risk, stated plainly: a single key is a single factor. Whoever holds it — or shell
access to the host — is the owner. Rotate the key by replacing `.admin-key.txt` (or the
environment variable) and restarting; existing sessions expire within the configured window.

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
