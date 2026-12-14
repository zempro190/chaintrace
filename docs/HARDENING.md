# Hardening guide

> "Unhackable" is a marketing word. This page is the honest version: every layer that is
> actually implemented, what it stops, and what it still cannot stop.

CHAINTRACE is a small single-service app with one authenticated area. The security work
below is proportional to that, not to a bank.

---

## 1. What is enforced in code (no configuration needed)

| Layer | Control | What it stops |
| --- | --- | --- |
| Upload handling | Zip is parsed **in memory**, never extracted; member count, per-file size, total uncompressed size and compression ratio are bounded before decompression | Zip bombs, disk-fill, path traversal, symlink tricks |
| Parsing | Manifests are treated as data only (stdlib JSON), line/component/key depth caps, no `eval`, no import of user content | Code execution through a hostile lockfile, quadratic blowups |
| Injection | SQLAlchemy ORM with bound parameters everywhere; no string-built SQL | SQL injection |
| XSS | React escapes by default, no `dangerouslySetInnerHTML` on user text; strict CSP without `unsafe-eval` | Stored and reflected script injection |
| Headers | CSP, `X-Frame-Options: DENY`, `frame-ancestors`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, HSTS on HTTPS, `object-src 'none'` | Clickjacking, MIME sniffing, referrer leakage, plugin abuse |
| Sessions | Random 128-bit session id in `localStorage`, every scan row keyed by it, object-level checks on every read/delete | Reading someone else's scans by guessing an id |
| Owner console | Owner id + scrypt password, constant-time compare, 5-attempt lockout, optional TOTP second factor, single active device, optional IP allowlist, HttpOnly + SameSite cookie signed with a random per-install key, `noindex` | Credential stuffing, cookie replay after a new login, console discovery, a leaked or phished password |
| CSRF on writes | Custom header required on every admin mutation, cookie is `SameSite=Strict` | Cross-site form posts |
| DoS | Body size limit checked before parsing, per-client scan rate limit, bounded scan concurrency | A single client freezing the worker |
| Errors | JSON error body only; no stack traces, no SQL, no file paths in responses | Information leakage |
| Supply chain | Runtime dependencies pinned; CI runs `pip-audit`, `npm audit`, `gitleaks`, pytest, type-check and build | Drifting into a known-vulnerable dependency |
| Own dependencies | The project scans itself: `.chaintraceignore` excludes the demo fixtures, everything else is clean (see README) | Silent regression in dependency hygiene |
| Disclosure | `/.well-known/security.txt` (RFC 9116) with a contact and expiry | Reports going nowhere |

---

## 2. Cloudflare in front (recommended for the public demo)

Free plan is enough. Create the site, point the domain at Render, then set:

| Setting | Value | Why |
| --- | --- | --- |
| Proxy status | **Proxied** (orange cloud) | Traffic flows through Cloudflare, hides the Render hostname |
| SSL/TLS mode | **Full (strict)** | Encrypted end to end, no "flexible" downgrade |
| Edge Certificates → Always Use HTTPS | **On** | No plaintext first request |
| Edge Certificates → Minimum TLS | **TLS 1.2** | Drops legacy protocol attacks |
| Edge Certificates → TLS 1.3 | **On** | Faster, safer handshake |
| HTTP Strict Transport Security | **On**, max-age 12 months, include subdomains | Browsers refuse plaintext later |
| Bot Fight Mode | **On** | Blocks the dumb half of the bot traffic for free |
| Security Level | **Medium** | Challenges obvious junk without hurting humans |
| Speed → Brotli | On | Smaller transfers |

**Rate limiting rules** (Security → WAF → Rate limiting rules):

| Path | Limit | Action |
| --- | --- | --- |
| `/api/admin/login` | 5 requests / minute per IP | Block for 10 minutes |
| `/api/scans` | 20 requests / minute per IP | Managed challenge |
| `/api/*` | 200 requests / minute per IP | Managed challenge |

**Cache rules** (Caching → Cache rules) — the app already sends correct headers, but be
explicit so a shared cache never stores a scan:

- `URI Path starts with /api/` → **Bypass cache**
- `URI Path equals /admin` → **Bypass cache**
- everything else → **Standard**

**Optional, if you get real traffic:** enable *Under Attack Mode* during a spike, and add a
WAF custom rule `(http.request.uri.path eq "/api/admin/login" and not http.request.method in {"POST"})`
→ block, so only POST reaches the login endpoint.

**Turnstile** can be added to the login form, but it requires a widget in the React page and
a server-side verify call. The current design deliberately avoids it: the console is not a
public signup, and lockout plus a 32-character password is enough for one owner.

---

## 3. Deploy environment (Render)

```
CHAINTRACE_ADMIN_USER=rana
CHAINTRACE_ADMIN_KEY=<generated>
CHAINTRACE_DATABASE_URL=postgresql+psycopg://...   # free SQLite is ephemeral on redeploy
CHAINTRACE_TRUST_PROXY=1                           # behind Render/Cloudflare
CHAINTRACE_ADMIN_IPS=<optional, your address>      # only if you want an address lock
```

`CHAINTRACE_ADMIN_KEY_HASH` is preferred over the plain key: `start.bat` prints one, or run
`python -c "from app.admin_auth import hash_key; print(hash_key('your-password'))"` and store
only the hash in the dashboard.

---

## 4. Verify it yourself

```bash
curl -sI https://<your-host>/ | grep -Ei "content-security|strict-transport|x-frame|referrer"
curl -s  https://<your-host>/.well-known/security.txt
curl -s -o /dev/null -w "%{http_code}\n" https://<your-host>/api/admin/overview   # 401
curl -s -o /dev/null -w "%{http_code}\n" -X POST https://<your-host>/api/admin/login \
  -H "Content-Type: application/json" -d '{"username":"rana","key":"wrong"}'      # 401, then 429 after 5
```

In the app: **SELF-GUARD → Run the audit** performs the same checks from the inside and shows
pass/warn/fail with evidence.

---

## 5. What is still not solved (read this before claiming "secure")

| Gap | Reality | Mitigation |
| --- | --- | --- |
| Single process, in-memory limits | Restarting clears the lockout counters | Acceptable for a demo; move counters to Redis if it ever serves real users |
| No account recovery | Losing the owner password means editing an environment variable; losing the phone means deleting `.admin-totp.txt` | Keep both somewhere safe |
| No WAF for app logic | Rules match paths and rates, not business misuse | Fine: there is no payment or signup flow |
| Free-tier cold start | The first request after 15 minutes takes ~20 s | Warm it before sharing a link |
| Upstream advisory data | A clean scan reflects OSV at scan time, not the future | The scan timestamp is shown everywhere |
| No legal/compliance controls | No SOC2, no data processing agreement, no audit log retention policy | Documented, not pretended |

Security is a set of trade-offs, not a finish line. This file exists so the trade-offs are
visible instead of buried.
