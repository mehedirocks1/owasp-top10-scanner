# OWASP Top 10 Scanner — one-click website security report

**By:** Mehedi Hasan (MehediRocks) · Infrizo IT Solutions · info@infrizo.com

A one-click scanner that maps safe black-box checks to the
**OWASP Top 10 (2021)** and returns a score out of 100, a grade (A–F), a
per-category verdict for all ten categories, and a fix list ordered by severity.

Two editions, same checks and scoring — use whichever fits your stack:

- **Python** (`python/owasp_scanner.py`) — CLI + browser UI, Python 3.9+
  standard library only, nothing to `pip install`.
- **PHP** (`owasp-scanner/` + `api/owasp.php`) — browser UI for any PHP 7.4+
  host with cURL. No framework, no database, no build step.

> Run it yourself for sites you own or have permission to test. It is
> deliberately **not** offered as a public hosted scanner.

## What it checks

| OWASP | Checks |
|---|---|
| A01 Broken Access Control | Public `.env` / `.git` exposure (status only), WordPress user enumeration, open redirect probe, directory listing |
| A02 Cryptographic Failures | HTTPS, HTTP→HTTPS redirect, HSTS strength, TLS certificate validity/expiry, mixed content, cookie `Secure` |
| A03 Injection | **Active scan** on discovered parameters: reflected XSS, SQLi error signal, SSTI (`{{7*7}}` confirmed twice), path traversal |
| A04 Insecure Design | `security.txt`, verbose error pages. Rate limiting = **NOT VERIFIED** |
| A05 Security Misconfiguration | CSP (enforcing vs report-only), clickjacking, `nosniff`, Referrer-Policy, Permissions-Policy, version disclosure |
| A06 Vulnerable Components | End-of-life jQuery detection, CMS generator version disclosure |
| A07 Auth Failures | Cookie `HttpOnly` / `SameSite`, password forms over HTTPS. MFA = **NOT VERIFIED** |
| A08 Data Integrity | Subresource Integrity on external scripts |
| A09 Logging & Monitoring | **NOT VERIFIED** from outside — never claimed safe |
| A10 SSRF | **NOT VERIFIED** — needs feature-level authorized testing |

## Honest scoring

- `NOT VERIFIED` items are **excluded from the score** — never counted as safe.
- A critical exposure (`.env` / `.git`) caps the score at 39; two or more
  high-severity failures cap it at 59.
- A one-click external scan cannot prove a site is secure. Authenticated,
  injection and business-logic testing need a full authorized audit.

## Safety rules (white-hat only)

- Caller must confirm ownership/permission before scanning.
- No brute force, no exploitation, no destructive payloads, no credential use.
- Sensitive-file probes record HTTP status only; bodies are discarded and
  never returned or stored. Cookie values and usernames are never returned.
- SSRF guard: public http/https on ports 80/443 only; private, reserved and
  local addresses are blocked; every redirect is re-validated and the
  connection is pinned to a validated public IP.
- Rate limited (12 scans / 10 minutes / IP).

## How to use — Python (recommended)

Requirements: Python 3.9+. No dependencies.

**One-click browser UI:**

```bash
git clone https://github.com/mehedirocks1/owasp-top10-scanner.git
cd owasp-top10-scanner
python3 python/owasp_scanner.py --serve --port 8080
# open http://localhost:8080/  →  enter URL, tick the authorization box, Scan
```

**Command line:**

```bash
python3 python/owasp_scanner.py https://example.com --authorized
python3 python/owasp_scanner.py https://example.com --authorized \
    --json report.json --html report.html
```

`--authorized` is required: it confirms you own the site or have permission
to scan it. The HTML report is print/PDF-ready (browser → Print → Save as PDF).

**Python API:** with `--serve` running,
`POST /api/scan` with JSON `{"url": "https://example.com", "authorized": true}`
→ JSON report (score, grade, categories, findings with evidence + fix, meta).

**Tests:** `python3 -m unittest discover -s tests -v`

## How to use — PHP

Requirements: PHP 7.4+ with cURL.

```bash
php -S localhost:8080 -t .
# open http://localhost:8080/owasp-scanner/
```

Deploy on your own host: upload `owasp-scanner/`, `api/`, `assets/` and
`index.php` to your web root.

API: `POST /api/owasp.php` with JSON
`{"url": "https://example.com", "authorized": true}` → JSON report
(score, grade, categories, findings with evidence + fix, meta).

## Spider, active scan & found-links inventory (Python 3.0)

Like OWASP ZAP's spider + active scan, the Python edition now:

1. **Spiders** up to 20 same-host pages (skips logout/delete/admin/checkout
   and binary files), collecting **every found link** (internal with HTTP
   status, external listed), broken links, forms (method/action/inputs/CSRF),
   scripts, images and query parameters — all shown in the web UI, CLI,
   HTML/PDF and JSON report as a **found-links inventory**.
2. **Active-scans** discovered parameters (benign, non-destructive probes):
   reflected XSS, SQL-injection error signal, SSTI, path traversal, plus
   HTTP TRACE/OPTIONS and Host-header reflection checks.
3. **Secret-code gate:** the scanner does not open without the owner's
   secret code. Only a salted PBKDF2 hash is stored in the code — never the
   plaintext. Web UI asks for the code first (HttpOnly session cookie);
   CLI needs `--code <code>` or `OWASP_SCANNER_CODE`. Wrong codes are
   slowed down; scan APIs return 401 until unlocked.

```bash
python3 python/owasp_scanner.py --serve --port 8080   # enter secret code in browser
python3 python/owasp_scanner.py https://example.com --authorized --code <secret>
```

## Changelog

- **Python 3.0.1** — secret code rotated (new salted PBKDF2 hash only;
  the previous code no longer opens the scanner). Update with `git pull`,
  then restart `--serve`.

- **Python 3.0.0** — ZAP-like spider (20 pages) + active scan (XSS/SQLi-error/
  SSTI/traversal on discovered parameters, TRACE, Host-header), full
  found-links/forms/scripts/images/parameters inventory in every report,
  secret-code gate (hash only) before the scanner opens.

- **Python 2.0.0** — real-time scan progress (live % bar, stage log via `/api/jobs`), beautiful dark UI, stronger checks: backup/debug exposure sweep (parallel), CORS, COOP/CORP, CSRF form signal, tabnabbing, robots/sitemap, tech fingerprint. ~40 checks.


- **Python 1.0.1** — fix `ERR_EMPTY_RESPONSE` when scanning sites behind
  Cloudflare (e.g. jonobarta.com): capped probe reads truncated gzipped
  error pages and the decoder raised `EOFError`, killing the handler.
  Bodies now decode as a stream, and any unexpected scan error returns a
  readable HTTP 500 page instead of an empty response. Update with
  `git pull`, then restart `--serve`.

## License

MIT — see [LICENSE](LICENSE).

---

Built by **Mehedi Hasan** (MehediRocks), Network & Cybersecurity Professional, Dhaka.
More: https://github.com/mehedirocks1 · https://infrizo.com
