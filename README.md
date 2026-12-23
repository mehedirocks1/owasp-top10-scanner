# OWASP Top 10 Scanner — one-click website security report

**Live:** https://tools.infrizo.com/owasp-scanner/
**By:** Mehedi Hasan (MehediRocks) · Infrizo IT Solutions · info@infrizo.com

A free, one-click, browser-based scanner that maps safe black-box checks to the
**OWASP Top 10 (2021)** and returns a score out of 100, a grade (A–F), a
per-category verdict for all ten categories, and a fix list ordered by severity.
Plain PHP — no framework, no database, no build step. Drop it on any PHP host
with cURL enabled.

## What it checks

| OWASP | Checks |
|---|---|
| A01 Broken Access Control | Public `.env` / `.git` exposure (status only), WordPress user enumeration, open redirect probe, directory listing |
| A02 Cryptographic Failures | HTTPS, HTTP→HTTPS redirect, HSTS strength, TLS certificate validity/expiry, mixed content, cookie `Secure` |
| A03 Injection | Benign reflected-XSS probe (unescaped reflection). SQL/command injection = **NOT VERIFIED** |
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

## Run it yourself

Requirements: PHP 7.4+ with cURL.

```bash
php -S localhost:8080 -t .
# open http://localhost:8080/owasp-scanner/
```

Deploy: upload `owasp-scanner/`, `api/`, `assets/` and `index.php` to your
web root (that is exactly how tools.infrizo.com runs it).

API: `POST /api/owasp.php` with JSON
`{"url": "https://example.com", "authorized": true}` → JSON report
(score, grade, categories, findings with evidence + fix, meta).

## License

MIT — see [LICENSE](LICENSE).

---

Built by **Mehedi Hasan**, Network & Cybersecurity Professional, Dhaka.
More tools: https://tools.infrizo.com · https://infrizo.com
