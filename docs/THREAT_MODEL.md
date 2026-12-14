# Threat model

Scope: the CHAINTRACE web service and the scanner it runs, from the moment a file is
submitted to the moment a report is downloaded.

## Assets

| Asset | Why it matters |
| --- | --- |
| Scan evidence (components, findings, scores) | The product's output; tampering destroys trust |
| Other users' scans | Session isolation is the only privacy boundary |
| Server availability | Scanning is CPU/IO bound; a trivial DoS ends the demo |
| The advisory cache and snapshot integrity | Wrong data → wrong security claims |
| Repository secrets / deployment config | Standard CI/CD hygiene |
| User trust in the score | A silently wrong score is worse than no score |

## Trust boundaries

```
[untrusted] file text ──► parser ──► [trusted] component list
[untrusted] HTTP headers/session id ──► ownership check ──► rows
[external]  api.osv.dev ──► advisory payloads ──► display (escaped)
[bundled]   osv_snapshot.json ──► advisory payloads (dated)
```

Nothing crosses from the file boundary into an execution context: uploaded content is
never imported, evaluated, installed, or used to build a path.

## Threats and controls

| # | Threat | Impact | Control | Residual risk |
| --- | --- | --- | --- | --- |
| 1 | Malformed/hostile manifest (huge file, deep JSON, 10⁶ lines) | CPU/memory exhaustion | 51 MB body cap, 16 M character cap, 40 k line cap, 6 k component cap, strict JSON | Large-but-legal files still cost time; bounded by concurrency gate |
| 1a | Hostile `.zip` (zip bomb, 10⁵ entries, path traversal names, binary manifests) | Memory/CPU exhaustion, crash | Entry limit 4,000, per-manifest 4 MB, 40 manifests, 60 MB uncompressed cap, 250:1 expansion guard, in-memory reads only, `utf-8-sig` strict decode, no extraction to disk, member paths never used as filesystem paths | A legal but huge archive still costs time; bounded by the concurrency gate |
| 2 | Parser crash / unhandled shape | 500s, broken demo | Shape checks on every parsed node, `ParseError` → 422, broad exception → 500 with type only | Exotic JSON could still surprise a corner case |
| 3 | JSON bomb / nesting | Stack or memory | stdlib `json` (C-accelerated, no recursion limit abuse at this depth), size cap first | None observed |
| 4 | Path traversal in SPA/static routes | Reading files outside `dist` | Resolved path must be inside `dist`, else fall back to `index.html` | Symlinks in `dist` would need care |
| 5 | XSS via advisory text | Session compromise | React escapes by default; HTML report escapes every field via `html.escape`; CSP `script-src 'self'` | `style-src` allows inline styles (needed for inline style attributes) |
| 6 | Cross-session scan read | Privacy leak | `session_id` checked on detail, delete and all three exports; tested | A leaked session id grants access (no accounts) |
| 7 | Scan flooding | DoS / cost | 12/min, 120/hour sliding window, 3 concurrent scans, request body cap | Per-IP keys can be shared behind NAT/proxy |
| 8 | Deleting demo scans | Broken first impression | Demo rows are read-only (`delete_scan` refuses them) | — |
| 9 | Advisory API unavailable | Empty results | Dated snapshot fallback + visible warning + `source` field | Snapshot can be stale; date is shown |
| 10 | Advisory data manipulated upstream | Wrong severity | Source and fetch time stored per scan; CVSS recomputed locally from the vector rather than trusting a number | Upstream data is still the source of truth |
| 11 | Overstated results | Misleading assurance | Confidence multiplier, "range only" labels, limitations in every report, no "100% secure" claim | Human misinterpretation |
| 12 | Secret leakage into the repo | Credential exposure | No API keys needed, `.env` ignored, `.env.example` only, SELF-GUARD secret scan, gitleaks in CI | Regex scanning is best-effort |
| 13 | Dependency compromise of CHAINTRACE | Supply-chain attack on the scanner | Pinned runtime requirements, lockfile for frontend, `pip-audit` + `npm audit` in CI | Unpinned transitive Python deps |
| 14 | SQL injection | Data loss/leak | SQLAlchemy expressions only, no string-built SQL | — |
| 15 | Clickjacking / MIME sniffing | UI redress | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff` | — |

### Admin console threats

| # | Threat | Impact | Control | Residual risk |
| --- | --- | --- | --- | --- |
| 16 | Credential guessing against `/api/admin/login` | Owner session stolen | 5 failures → 15 min lockout, constant-time scrypt verify, generic errors | Distributed sources can try slowly; no 2FA yet |
| 17 | Session token forgery or replay | Admin access | HMAC-SHA256 over the payload with a server-derived secret; 8 h expiry; single-character tampering tested | A stolen cookie is valid until expiry (HttpOnly limits theft to the browser) |
| 18 | CSRF on admin writes | Silently curated advisories | `SameSite=Strict` + required `X-ChainTrace-Admin` header | — |
| 19 | Admin key leaked in logs / repo / client bundle | Full admin access | Key lives only in the environment; hashed at rest; never returned by an API; test asserts the key is absent from `/api/admin/settings` | Host-level compromise is out of scope |
| 20 | Panel discovered and probed | Information disclosure | Routes answer `401` uniformly, `/admin` is unlinked, `noindex`, no error detail leaks | The path is guessable — security rests on the key, not obscurity |
| 21 | Curated advisory abuse (XSS via summary/details) | Script execution in the owner's browser | React escapes text; CSP `script-src 'self'`; the report renderer escapes the same fields | — |
| 22a | Username enumeration through login errors | Small information leak | Single generic message for either wrong field |
| 22b | Stolen cookie replayed on a second device | Parallel admin session | Newest login invalidates older tokens; cookie is HttpOnly so theft needs the browser itself |
| 22c | `X-Forwarded-For` spoofed to defeat the IP allowlist | Allowlist bypass | Header is trusted only because the deploy sits behind a proxy that overwrites it; set `CHAINTRACE_TRUST_PROXY=0` otherwise |
| 22 | Curated rule matches too much (`*`) | False findings | Version spec is explicit, visible per finding, and marked `CT-` so it is never confused with a published advisory | Owner judgement |

## Abuse cases explicitly out of scope

- Analysing private source code: only manifest metadata is read.
- Running untrusted build scripts: never done (a deliberate product limitation).
- Guaranteeing absence of vulnerabilities: impossible; see the honesty rule.
- Multi-tenant quotas and billing: no accounts yet.

## Reviewing this model

Every control in the table maps to code:

| Control | Location |
| --- | --- |
| Body/character limits | `config.py`, `middleware.py`, `api.py` |
| Parse bounds | `parsers.py` (`max_components`, line caps) |
| Ownership checks | `services.get_scan`, `delete_scan`, `api.py` exports |
| Output escaping | `report.py`, React components |
| Security headers | `middleware.py` |
| Rate limiting | `ratelimit.py` |
| Secret + config checks | `selfguard.py` |
| Dependency audit | `.github/workflows/ci.yml`, SELF-GUARD |

Change this document when a control moves. A threat model that drifts from the code is
decoration.
