#!/usr/bin/env python3
"""
OWASP Top 10 (2021) one-click scanner — Python edition.

Safe, non-destructive, black-box checks only. No brute force, no exploitation,
no credential use, no destructive/injection payloads. Sensitive-file probes
record HTTP status only; bodies are discarded and never returned or stored.
Cookie values and usernames are never returned.

Authorized use only: you must confirm you own the target or have permission.

Usage:
  CLI : python3 owasp_scanner.py https://example.com --authorized
        python3 owasp_scanner.py https://example.com --authorized --json report.json --html report.html
  Web : python3 owasp_scanner.py --serve --port 8080
        then open http://localhost:8080/

Python 3.9+ standard library only — nothing to pip install.
By Mehedi Hasan (MehediRocks), Infrizo IT Solutions. MIT license.
"""
import argparse
import hashlib
import hmac
import html as html_mod
import os
import secrets
import http.client
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
import traceback
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
import zlib
from collections import defaultdict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import (parse_qs, parse_qsl, quote, urldefrag, urlencode,
                          urljoin, urlparse)

VERSION = "3.0.1"
# Secret-code gate: ONLY a salted PBKDF2 hash is stored, never the code.
_GATE_SALT = bytes.fromhex("a3467546d69ef07b8e75d907d434e056")
_GATE_HASH = bytes.fromhex(
    "f14efb6affe5f21d5265fbb83982f5cd523a79012d72bf0d21e3786bc8def488")


def verify_secret_code(code):
    if not code:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", str(code).strip().encode(),
                                 _GATE_SALT, 200000)
    return hmac.compare_digest(digest, _GATE_HASH)
USER_AGENT = "OWASP-Top10-Scanner-Python/%s (+https://github.com/mehedirocks1/owasp-top10-scanner)" % VERSION

OWASP_NAMES = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}


class ScanError(Exception):
    pass


# ---------------------------------------------------------------- SSRF guard
def resolve_public_ips(host):
    """Return list of IPs only if every answer is a public/global address."""
    host = (host or "").strip("[] \t.").lower()
    if not host or host == "localhost" or host.endswith((".local", ".internal")):
        return None
    try:
        ips = [str(ipaddress.ip_address(host))]
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                            r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", host):
            return None
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return None
        ips = sorted({info[4][0] for info in infos})
    if not ips:
        return None
    for ip in ips:
        # Any private / reserved / loopback / link-local answer blocks the scan.
        if not ipaddress.ip_address(ip).is_global:
            return None
    return ips


def validate_url(url):
    """Return (parsed, port, ips) or None if the URL must not be scanned."""
    try:
        p = urlparse(url)
        port = p.port
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https") or not p.hostname:
        return None
    if p.username or p.password:
        return None
    port = port or (443 if p.scheme.lower() == "https" else 80)
    if port not in (80, 443):
        return None
    ips = resolve_public_ips(p.hostname)
    if not ips:
        return None
    return p, port, ips


# ---------------------------------------------------------------- fetching
def _decode_body(raw, content_encoding, max_bytes):
    """Decode a possibly truncated gzip/deflate body without ever raising.

    Probe reads are capped (e.g. 1 KB for /.env), so a gzipped error page
    arrives truncated. gzip.decompress() raises EOFError on that, which used
    to kill the request handler thread and the browser saw ERR_EMPTY_RESPONSE.
    A streaming decompressobj returns whatever prefix decoded cleanly.
    """
    if not raw:
        return ""
    enc = (content_encoding or "").lower()
    if "gzip" in enc or "deflate" in enc:
        for wbits in (31, 47, -15):  # gzip, auto zlib/gzip, raw deflate
            try:
                out = zlib.decompressobj(wbits).decompress(raw, max_bytes)
                if out:
                    return out.decode("utf-8", "ignore")
            except (zlib.error, EOFError, OSError):
                continue
        return raw.decode("utf-8", "ignore")
    return raw[:max_bytes].decode("utf-8", "ignore")


def _fetch_once(url, max_bytes, timeout, verify_tls=True, method="GET",
                extra_headers=None):
    """One request, pinned to a validated public IP. No redirect following."""
    v = validate_url(url)
    if not v:
        return {"ok": False, "error": "Blocked or unresolvable URL "
                "(private/reserved addresses are never scanned).",
                "status": 0, "headers": {}, "cookies": [], "body": "",
                "final_url": url, "chain": [], "ms": 0,
                "tls_error": None, "cert_expires": None}
    p, port, ips = v
    host = p.hostname.lower()
    pin = next((i for i in ips if ":" not in i), ips[0])  # prefer IPv4
    family = socket.AF_INET6 if ":" in pin else socket.AF_INET
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    t0 = time.time()
    cert_expires = None
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((pin, port, 0, 0) if family == socket.AF_INET6 else (pin, port))
        if p.scheme.lower() == "https":
            if verify_tls:
                ctx = ssl.create_default_context()
            else:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
            cert = sock.getpeercert() or {}
            cert_expires = cert.get("notAfter")
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        host_header = host if port in (80, 443) else "%s:%d" % (host, port)
        req_headers = {
            "Host": host_header,
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "gzip",
            "Connection": "close",
        }
        if extra_headers:
            req_headers.update(extra_headers)
        conn.request(method, quote(path, safe="/:?&=#%+@!$&'()*+,;~._-"),
                     headers=req_headers)
        resp = conn.getresponse()
        try:
            raw = resp.read(max_bytes + 1)[:max_bytes]
        except http.client.IncompleteRead as e:
            raw = (e.partial or b"")[:max_bytes]
        headers, cookies = {}, []
        for k, val in resp.getheaders():
            if k.lower() == "set-cookie":
                cookies.append(val)
            else:
                headers[k.lower()] = val
        body = _decode_body(raw, headers.get("content-encoding", ""), max_bytes)
        conn.close()
        return {"ok": True, "error": None, "status": resp.status,
                "headers": headers, "cookies": cookies,
                "body": body,
                "final_url": url, "chain": [], "ms": round((time.time() - t0) * 1000),
                "tls_error": None, "cert_expires": cert_expires}
    except ssl.SSLError as e:
        return {"ok": False, "error": str(e), "status": 0, "headers": {},
                "cookies": [], "body": "", "final_url": url, "chain": [],
                "ms": round((time.time() - t0) * 1000),
                "tls_error": str(e) or "TLS verification failed",
                "cert_expires": cert_expires}
    except Exception as e:  # never let a probe crash the scan / handler
        return {"ok": False, "error": str(e) or "Request failed", "status": 0,
                "headers": {}, "cookies": [], "body": "", "final_url": url,
                "chain": [], "ms": round((time.time() - t0) * 1000),
                "tls_error": None, "cert_expires": cert_expires}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def fetch_url(url, max_bytes=524288, timeout=8, method="GET", extra_headers=None):
    """Fetch with manual redirects; every hop is re-validated (SSRF guard)."""
    chain = []
    for hop in range(6):
        r = _fetch_once(url, max_bytes, timeout, method=method,
                        extra_headers=extra_headers)
        tls_error = r["tls_error"]
        if tls_error and r["status"] == 0:
            # Retry unverified ONLY to inspect the public page; the TLS
            # failure itself is reported as a finding.
            r2 = _fetch_once(url, max_bytes, timeout, verify_tls=False,
                             method=method, extra_headers=extra_headers)
            if r2["status"]:
                r = r2
                r["tls_error"] = tls_error
        chain.append({"url": url, "status": r["status"]})
        r["chain"] = chain
        loc = r["headers"].get("location")
        if method == "GET" and r["status"] in (301, 302, 303, 307, 308) and loc and hop < 5:
            url = urljoin(url, loc)
            continue
        r["final_url"] = url
        return r
    r["ok"] = False
    r["error"] = "Too many redirects."
    return r


# ---------------------------------------------------------------- findings
def _add(findings, owasp, fid, title, status, severity, evidence, fix, weight):
    earned = weight if status == "pass" else (round(weight / 2, 1) if status == "warn" else 0)
    findings.append({
        "owasp": owasp, "id": fid, "title": title, "status": status,
        "severity": severity, "evidence": evidence, "fix": fix,
        "weight": weight,
        "earned": None if status == "not_verified" else earned,
    })


def score_findings(findings):
    counts = {"pass": 0, "warn": 0, "fail": 0, "not_verified": 0}
    sev_fail = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    max_w = earned = 0.0
    for f in findings:
        counts[f["status"]] += 1
        if f["status"] != "not_verified":
            max_w += f["weight"]
            earned += f["earned"] or 0
        if f["status"] == "fail" and f["severity"] in sev_fail:
            sev_fail[f["severity"]] += 1
    score = int(round(earned / max_w * 100)) if max_w else 0
    if sev_fail["critical"] > 0:
        score = min(score, 39)
    elif sev_fail["high"] >= 2:
        score = min(score, 59)
    grade = ("A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70
             else "D" if score >= 55 else "E" if score >= 40 else "F")
    if sev_fail["critical"]:
        verdict = "Critical exposure found — fix it today."
    elif score >= 85:
        verdict = "Strong baseline. Fix the warnings and keep it patched."
    elif score >= 65:
        verdict = "Decent baseline, but real gaps remain."
    else:
        verdict = "Weak baseline — several OWASP Top 10 controls are missing."
    return score, grade, verdict, counts, sev_fail


# ------------------------------------------------- spider + active scan
_SKIP_PATH = re.compile(r"(logout|signout|sign-out|delete|remove|destroy|"
                        r"unsubscribe|wp-admin|/admin/|checkout|cart/add)", re.I)
_BINARY_EXT = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico",
               ".pdf", ".zip", ".gz", ".mp4", ".mp3", ".css", ".js",
               ".woff", ".woff2", ".ttf", ".xml", ".json")
_SQL_ERROR = re.compile(
    r"(SQLSTATE|You have an error in your SQL syntax|mysql_fetch|"
    r"ORA-\d{5}|PostgreSQL.*ERROR|pg_query|SQLite3::|Unclosed quotation|"
    r"Microsoft OLE DB|ODBC SQL Server|PDOException)", re.I)


def _clean_url(base, href):
    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:",
                                    "data:", "blob:")):
        return None
    u = urldefrag(urljoin(base, html_mod.unescape(href.strip())))[0]
    p = urlparse(u)
    return u if p.scheme in ("http", "https") and p.hostname else None


def extract_inventory(page, base_url):
    """Everything visible on a page: links, forms, scripts, images, params."""
    host = urlparse(base_url).hostname
    links, scripts, images, forms = {}, set(), set(), []
    for href in re.findall(r"<a[^>]+href=[\"']([^\"']+)", page, re.I):
        u = _clean_url(base_url, href)
        if u:
            links[u] = "internal" if urlparse(u).hostname == host else "external"
    for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)", page, re.I):
        u = _clean_url(base_url, src)
        if u:
            scripts.add(u)
    for src in re.findall(r"<img[^>]+src=[\"']([^\"']+)", page, re.I):
        u = _clean_url(base_url, src)
        if u:
            images.add(u)
    for tag in re.findall(r"(<form[^>]*>.*?</form>)", page, re.I | re.S):
        open_tag = re.match(r"<form[^>]*>", tag, re.I).group(0)
        action = re.search(r"action=[\"']([^\"']*)", open_tag, re.I)
        method = re.search(r"method=[\"'](\w+)", open_tag, re.I)
        inputs = re.findall(r"<input[^>]+name=[\"']([^\"']+)", tag, re.I)
        forms.append({
            "action": _clean_url(base_url, action.group(1)) if action and action.group(1) else base_url,
            "method": (method.group(1).upper() if method else "GET"),
            "inputs": inputs[:20],
            "has_password": bool(re.search(r"type=[\"']password", tag, re.I)),
            "has_csrf": bool(re.search(r"csrf|_token|nonce", tag, re.I)),
            "found_on": base_url,
        })
    title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    return {"links": links, "scripts": sorted(scripts),
            "images": sorted(images), "forms": forms,
            "title": re.sub(r"\s+", " ", title.group(1)).strip()[:160] if title else ""}


def _mutate_url(url, param, value):
    p = urlparse(url)
    pairs = [(k, value if k == param else v)
             for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return p._replace(query=urlencode(pairs)).geturl()


def spider_and_active(final, main, probe, emit):
    """ZAP-like: spider same-host pages, inventory everything, then active
    probes (benign, non-destructive) on discovered parameters."""
    host = urlparse(final).hostname
    inv = extract_inventory(main["body"], final)
    all_links = dict(inv["links"])
    scripts, images, forms = set(inv["scripts"]), set(inv["images"]), list(inv["forms"])
    pages = [{"url": final, "status": main["status"], "title": inv["title"],
              "ms": main["ms"], "links_found": len(inv["links"])}]
    visited = {final}
    queue = [u for u, t in all_links.items() if t == "internal"
             and not _SKIP_PATH.search(u)
             and not urlparse(u).path.lower().endswith(_BINARY_EXT)]
    emit(62, "Spidering site (ZAP-like)",
         "Crawling same-host pages, collecting every link/form")
    while queue and len(pages) < 20:
        url = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)
        r = probe(url, 262144, 6)
        if not r["status"]:
            continue
        sub = extract_inventory(r["body"], r["final_url"])
        pages.append({"url": r["final_url"], "status": r["status"],
                      "title": sub["title"], "ms": r["ms"],
                      "links_found": len(sub["links"])})
        for u, t in sub["links"].items():
            if u not in all_links:
                all_links[u] = t
                if (t == "internal" and u not in visited
                        and not _SKIP_PATH.search(u)
                        and not urlparse(u).path.lower().endswith(_BINARY_EXT)):
                    queue.append(u)
        scripts.update(sub["scripts"]); images.update(sub["images"])
        forms.extend(sub["forms"])
        emit(62 + int(10 * len(pages) / 20), "Spidering site (ZAP-like)",
             "%d pages · %d links found" % (len(pages), len(all_links)))

    # Link status inventory (internal only; external listed, not fetched)
    emit(73, "Checking found links", "Status of internal links")
    page_status = {p["url"]: p["status"] for p in pages}
    unchecked = [u for u, t in all_links.items()
                 if t == "internal" and u not in page_status][:30]
    if unchecked:
        with ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(lambda u: probe(u, 1024, 5), unchecked))
        for u, r in zip(unchecked, results):
            page_status[u] = r["status"]
    link_rows = [{"url": u, "type": t,
                  "status": page_status.get(u) if t == "internal" else None}
                 for u, t in sorted(all_links.items())]
    broken = [x for x in link_rows if x["status"] and x["status"] >= 400]
    params = sorted({k for u in all_links
                     for k, _ in parse_qsl(urlparse(u).query)})

    # ---- Active scan on discovered parameters (benign probes only)
    emit(78, "Active scan (ZAP-like)",
         "XSS / SQLi-error / SSTI / traversal probes on parameters")
    param_urls = [u for u, t in all_links.items()
                  if t == "internal" and urlparse(u).query][:12]
    if not param_urls:
        param_urls = [final + ("&" if "?" in final else "?") + "q=test"]
    active = {"xss": [], "sqli": [], "ssti": [], "traversal": [],
              "params_tested": 0, "urls_tested": 0}
    marker = "owaspxss7f3a\"'><svg"
    for url in param_urls:
        active["urls_tested"] += 1
        for param, _ in parse_qsl(urlparse(url).query)[:4]:
            if active["params_tested"] >= 16:
                break
            active["params_tested"] += 1
            r = probe(_mutate_url(url, param, marker), 131072, 6)
            if marker in r["body"]:
                active["xss"].append({"url": url, "param": param})
            r = probe(_mutate_url(url, param, "1'"), 131072, 6)
            if _SQL_ERROR.search(r["body"]):
                active["sqli"].append({"url": url, "param": param,
                                        "signal": "SQL error text in response"})
            r = probe(_mutate_url(url, param, "{{7*7}}"), 131072, 6)
            if "49" in r["body"] and "{{7*7}}" not in r["body"]:
                # confirm with a second expression to avoid false positives
                r2 = probe(_mutate_url(url, param, "{{8*8}}"), 131072, 6)
                if "64" in r2["body"] and "{{8*8}}" not in r2["body"]:
                    active["ssti"].append({"url": url, "param": param})
            r = probe(_mutate_url(url, param, "../../robots.txt"), 65536, 6)
            if re.search(r"(?im)^\s*(User-agent|Sitemap)\s*:", r["body"]):
                active["traversal"].append({"url": url, "param": param,
                                             "signal": "robots.txt content via traversal"})
    # HTTP methods + Host-header reflection
    opt = fetch_url(final, 4096, 6, method="OPTIONS")
    trace = fetch_url(final, 4096, 6, method="TRACE")
    active["allow"] = opt["headers"].get("allow", "")
    active["trace_status"] = trace["status"]
    host_probe = fetch_url(final, 65536, 6,
                           extra_headers={"Host": "evil.example.com"})
    active["host_reflected"] = "evil.example.com" in (
        host_probe["body"] + host_probe["headers"].get("location", ""))
    inventory = {
        "pages_crawled": pages, "links": link_rows, "broken_links": broken,
        "external_links": [x["url"] for x in link_rows if x["type"] == "external"],
        "forms": forms[:50], "scripts": sorted(scripts)[:100],
        "images": sorted(images)[:100], "parameters": params,
        "counts": {"pages": len(pages), "links": len(link_rows),
                   "internal": sum(1 for x in link_rows if x["type"] == "internal"),
                   "external": sum(1 for x in link_rows if x["type"] == "external"),
                   "broken": len(broken), "forms": len(forms),
                   "scripts": len(scripts), "images": len(images),
                   "parameters": len(params)},
    }
    return inventory, active


def scan(raw_url, authorized, progress=None):
    def emit(pct, stage, detail=''):
        if progress:
            try: progress({'percent':pct,'stage':stage,'detail':detail,'at':datetime.now(timezone.utc).isoformat()})
            except Exception: pass
    emit(2,'Validating target','Authorization + SSRF guard')
    if not authorized:
        raise ScanError("Please confirm you own this site or have permission to scan it.")
    raw = (raw_url or "").strip()
    if not raw:
        raise ScanError("Enter a website URL, e.g. https://example.com")
    if not re.match(r"https?://", raw, re.I):
        raw = "https://" + raw
    v0 = validate_url(raw)
    if not v0:
        raise ScanError("That URL cannot be scanned. Use a public http/https site "
                        "on port 80/443; private, reserved and local addresses are blocked.")
    p0 = v0[0]
    started = time.time()
    requests = 0

    def probe(url, max_bytes=65536, timeout=6):
        nonlocal requests
        requests += 1
        return fetch_url(url, max_bytes, timeout)

    emit(8,'Fetching homepage','TLS, headers, cookies, HTML')
    main = probe(raw, 524288, 8)
    if not main["ok"] and main["status"] == 0:
        raise ScanError("Could not reach that site: %s" % (main["error"] or "request failed"))
    final = main["final_url"]
    fp = urlparse(final)
    final_base = "%s://%s" % (fp.scheme, fp.hostname)
    is_https = fp.scheme.lower() == "https"
    h, page = main["headers"], main["body"]
    path = p0.path or "/"

    emit(22,'Access-control probes','.env, .git, backups, redirects (status only)')
    http_probe = probe("http://%s%s" % (p0.hostname, path))
    env_probe = probe(final_base + "/.env", 1024)          # status only, body discarded
    git_probe = probe(final_base + "/.git/HEAD", 1024)     # status only, body discarded
    sec_txt = probe(final_base + "/.well-known/security.txt", 16384)
    if sec_txt["status"] != 200:
        sec_txt = probe(final_base + "/security.txt", 16384)
    not_found = probe(final_base + "/owasp-probe-not-found-404")
    marker = "owaspprobe\"'><x"
    sep = "&" if "?" in final else "?"
    reflect = probe(final + sep + "owasp_probe=" + quote(marker), 262144)
    redirect_probe = probe(final + sep + "next=" + quote("https://example.com/"), 16384)

    emit(45,'Fingerprinting','CMS, libraries, forms, scripts')
    is_wp = any(s in page for s in ("wp-content", "wp-includes", "WordPress"))
    wp_users = probe(final_base + "/wp-json/wp/v2/users") if is_wp else None
    emit(50,'Exposure sweep','Backup/config/debug files, robots, CORS (parallel)')
    _paths=["/.env.bak","/wp-config.php.bak","/.DS_Store","/phpinfo.php","/backup.zip","/.git/config","/robots.txt","/sitemap.xml"]
    with ThreadPoolExecutor(max_workers=8) as ex:
        _res=list(ex.map(lambda x: probe(final_base+x,1024),_paths))
    extra=dict(zip(_paths,_res)); requests+=0

    inventory, active = spider_and_active(final, main, probe, emit)
    emit(88,'Analyzing OWASP A01-A10','Scoring evidence')
    f = []
    add = lambda *a: _add(f, *a)  # noqa: E731

    # A01 Broken Access Control
    add("A01", "env-exposed", "Environment file (.env) not publicly exposed",
        "fail" if env_probe["status"] == 200 else "pass", "critical",
        "/.env returned HTTP %d%s" % (env_probe["status"],
            " — file is downloadable. Contents were not read or stored."
            if env_probe["status"] == 200 else ""),
        "Block /.env at the web server, move secrets outside the web root, and "
        "rotate every credential in it — treat them as leaked.", 10)
    add("A01", "git-exposed", "Git repository (.git) not publicly exposed",
        "fail" if git_probe["status"] == 200 else "pass", "critical",
        "/.git/HEAD returned HTTP %d" % git_probe["status"],
        "Block /.git at the web server and deploy without the .git directory.", 8)
    if wp_users is not None:
        count = 0
        if wp_users["status"] == 200:
            try:
                data = json.loads(wp_users["body"])
                count = len(data) if isinstance(data, list) else 0
            except ValueError:
                pass
        add("A01", "wp-user-enum", "WordPress user enumeration blocked",
            "fail" if wp_users["status"] == 200 and count else "pass", "medium",
            "/wp-json/wp/v2/users returned HTTP %d%s" % (wp_users["status"],
                " listing %d account(s) (names not stored)" % count if count else ""),
            "Require authentication for /wp-json/wp/v2/users and block ?author=N enumeration.", 5)
    open_redirect = fp.hostname != "example.com" and any(
        urlparse(c["url"]).hostname == "example.com"
        for c in redirect_probe["chain"][1:])
    add("A01", "open-redirect", "No open redirect via common parameters",
        "fail" if open_redirect else "pass", "medium",
        "A ?next=https://example.com/ probe redirected off-site." if open_redirect
        else "Redirect probe stayed on-site (HTTP %d)." % redirect_probe["status"],
        "Allow-list redirect targets to local paths only.", 4)
    dir_listing = bool(re.search(r"<title>\s*Index of /", page, re.I))
    add("A01", "dir-listing", "Directory listing disabled",
        "fail" if dir_listing else "pass", "high",
        "Homepage looks like a directory index." if dir_listing
        else "No directory index detected on the homepage.",
        "Disable autoindex / directory browsing on the web server.", 5)

    # A02 Cryptographic Failures
    add("A02", "https", "Site served over HTTPS",
        "pass" if is_https else "fail", "high", "Final URL: " + final,
        "Install a valid certificate and force HTTPS everywhere.", 8)
    http_ok = 200 <= http_probe["status"] < 400 and \
        urlparse(http_probe["final_url"]).scheme == "https"
    add("A02", "http-redirect", "HTTP redirects to HTTPS",
        "pass" if http_ok else "fail", "medium",
        "http:// probe ended at %s (HTTP %d)" % (http_probe["final_url"], http_probe["status"]),
        "Redirect all HTTP traffic to HTTPS with a 301.", 5)
    hsts = h.get("strict-transport-security", "")
    m = re.search(r"max-age=(\d+)", hsts)
    add("A02", "hsts", "HSTS header present",
        ("pass" if m and int(m.group(1)) >= 15552000 else "warn")
        if is_https and "max-age" in hsts.lower() else "fail", "medium",
        "Strict-Transport-Security: " + hsts if hsts else "No Strict-Transport-Security header.",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains "
        "(after HTTPS works everywhere).", 5)
    if is_https:
        days = None
        if main["cert_expires"]:
            try:
                exp = datetime.strptime(main["cert_expires"], "%b %d %H:%M:%S %Y %Z")
                days = (exp.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
            except ValueError:
                pass
        add("A02", "tls-cert", "TLS certificate valid and not expiring soon",
            "fail" if main["tls_error"] else ("warn" if days is not None and days < 14 else "pass"),
            "high",
            "TLS verification failed: " + str(main["tls_error"]) if main["tls_error"]
            else "Certificate expires %s%s" % (main["cert_expires"] or "unknown",
                 " (%d days)" % days if days is not None else ""),
            "Renew/replace the certificate and enable auto-renewal.", 6)
    mixed = len(re.findall(r"(?:src|href)\s*=\s*[\"']http://", page, re.I))
    add("A02", "mixed-content", "No mixed (HTTP) content on HTTPS page",
        "warn" if not is_https else ("fail" if mixed else "pass"), "medium",
        "%d http:// resource reference(s) found in HTML." % mixed,
        "Load every script, style, image and font over HTTPS.", 4)

    cookies = main["cookies"]
    names = [c.split("=", 1)[0].strip() for c in cookies]
    n = len(cookies)
    def flag_count(pattern):
        return sum(1 for c in cookies if re.search(pattern, c, re.I))
    c_secure, c_http, c_same = flag_count(r";\s*Secure"), flag_count(r";\s*HttpOnly"), flag_count(r";\s*SameSite=")
    add("A02", "cookie-secure", "Cookies use the Secure flag",
        "pass" if n == 0 or c_secure == n else "warn", "medium",
        "No cookies set on the homepage." if n == 0 else
        "%d/%d cookie(s) Secure (%s)" % (c_secure, n, ", ".join(names[:6])),
        "Set Secure on every cookie so it is never sent over HTTP.", 3)

    # A03 Injection
    reflected = marker in reflect["body"]
    add("A03", "reflected-xss", "Probe input is not reflected unescaped (reflected XSS signal)",
        "fail" if reflected else "pass", "high",
        "A benign probe string came back unescaped in the HTML." if reflected
        else "Probe string was absent or safely encoded in the response.",
        "Context-encode all user input on output and add a strict Content-Security-Policy.", 8)
    add("A03", "sqli", "SQL injection error probe (active scan)",
        "fail" if active["sqli"] else "pass", "critical",
        ("SQL error signal at: " + "; ".join(
            "%s [%s]" % (x["url"], x["param"]) for x in active["sqli"][:5]))
        if active["sqli"] else
        "Active probe on %d parameter(s) produced no SQL error signal. "
        "Blind/time-based SQLi still needs a full audit." % active["params_tested"],
        "Use parameterized queries everywhere; never build SQL from input.", 8)
    add("A03", "active-xss", "Reflected XSS active scan on discovered parameters",
        "fail" if active["xss"] else "pass", "high",
        ("Unescaped reflection at: " + "; ".join(
            "%s [%s]" % (x["url"], x["param"]) for x in active["xss"][:5]))
        if active["xss"] else
        "No unescaped reflection on %d tested parameter(s)." % active["params_tested"],
        "Context-encode all output; add a strict CSP.", 8)
    add("A03", "ssti", "Server-side template injection probe (active scan)",
        "fail" if active["ssti"] else "pass", "critical",
        ("Template expression evaluated at: " + "; ".join(
            "%s [%s]" % (x["url"], x["param"]) for x in active["ssti"][:5]))
        if active["ssti"] else "No template evaluation signal on tested parameters.",
        "Never render user input as a template; use sandboxed templates.", 6)
    add("A01", "traversal", "Path traversal probe (active scan)",
        "fail" if active["traversal"] else "pass", "high",
        ("Traversal signal at: " + "; ".join(
            "%s [%s]" % (x["url"], x["param"]) for x in active["traversal"][:5]))
        if active["traversal"] else "No traversal signal on tested parameters.",
        "Allow-list file names; resolve paths inside a fixed base directory.", 6)
    add("A05", "http-methods", "Dangerous HTTP methods (TRACE) disabled",
        "fail" if active["trace_status"] == 200 else "pass", "medium",
        "OPTIONS Allow: %s · TRACE returned HTTP %d" % (
            active["allow"] or "not advertised", active["trace_status"]),
        "Disable TRACE and any method the app does not use.", 3)
    add("A05", "host-header", "Host header not reflected / trusted blindly",
        "fail" if active["host_reflected"] else "pass", "medium",
        "A spoofed Host header was reflected in the response."
        if active["host_reflected"] else "Spoofed Host header was not reflected.",
        "Allow-list Host values; build absolute URLs from configuration.", 3)
    add("A04", "broken-links", "No broken internal links found by spider",
        "warn" if inventory["broken_links"] else "pass", "low",
        "%d broken internal link(s) of %d checked: %s" % (
            len(inventory["broken_links"]), inventory["counts"]["internal"],
            "; ".join("%s (HTTP %s)" % (x["url"], x["status"])
                      for x in inventory["broken_links"][:5]) or "none"),
        "Fix or remove broken links; they hurt users, SEO and trust.", 2)

    # A04 Insecure Design
    sec_ok = sec_txt["status"] == 200 and "Contact:" in sec_txt["body"]
    add("A04", "security-txt", "security.txt published with a contact",
        "pass" if sec_ok else "warn", "low",
        "Found at " + sec_txt["final_url"] if sec_ok
        else "No valid /.well-known/security.txt with a Contact field.",
        "Publish /.well-known/security.txt so researchers can report issues to you.", 2)
    verbose = bool(re.search(r"(SQLSTATE|Fatal error|Stack trace|Traceback|ORA-\d+|"
                             r"mysql_fetch|PDOException)", not_found["body"], re.I))
    add("A04", "verbose-errors", "Error pages do not leak stack traces / SQL errors",
        "fail" if verbose else "pass", "medium",
        "A not-found probe returned HTTP %d %s" % (not_found["status"],
            "with verbose error text." if verbose else "with no stack trace or SQL error text."),
        "Show generic error pages in production; log details server-side only.", 4)
    add("A04", "rate-limit", "Login / form rate limiting", "not_verified", "medium",
        "Not tested: verifying rate limits needs repeated login attempts, which "
        "this scanner does not do.",
        "Rate-limit and lock out repeated login, password-reset and form submissions.", 0)

    # A05 Security Misconfiguration
    csp, csp_ro = h.get("content-security-policy", ""), h.get("content-security-policy-report-only", "")
    add("A05", "csp", "Content-Security-Policy present",
        ("warn" if "'unsafe-inline'" in csp and "script-src" in csp else "pass") if csp
        else ("warn" if csp_ro else "fail"), "medium",
        "CSP: " + csp[:180] if csp else
        ("Report-Only CSP only — it reports but does not block." if csp_ro
         else "No Content-Security-Policy header."),
        "Add an enforcing CSP, starting Report-Only, then tighten script-src.", 6)
    xfo = h.get("x-frame-options", "")
    add("A05", "clickjacking", "Clickjacking protection (X-Frame-Options / frame-ancestors)",
        "pass" if xfo or "frame-ancestors" in csp else "fail", "medium",
        "X-Frame-Options: " + xfo if xfo else
        ("CSP frame-ancestors set." if "frame-ancestors" in csp else "Neither header present."),
        "Send X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.", 4)
    add("A05", "nosniff", "X-Content-Type-Options: nosniff",
        "pass" if h.get("x-content-type-options", "").lower() == "nosniff" else "fail", "low",
        "Header: " + h.get("x-content-type-options", "missing"),
        "Send X-Content-Type-Options: nosniff.", 3)
    add("A05", "referrer", "Referrer-Policy present",
        "pass" if h.get("referrer-policy") else "warn", "low",
        "Header: " + h.get("referrer-policy", "missing"),
        "Send Referrer-Policy: strict-origin-when-cross-origin.", 2)
    add("A05", "permissions", "Permissions-Policy present",
        "pass" if h.get("permissions-policy") else "warn", "low",
        "Header: " + h.get("permissions-policy", "missing"),
        "Send a Permissions-Policy disabling camera/microphone/geolocation you do not use.", 2)
    server, powered = h.get("server", ""), h.get("x-powered-by", "")
    add("A05", "version-disclosure", "Server / framework version not disclosed",
        "warn" if re.search(r"\d+\.\d+", server) or powered else "pass", "low",
        ("Server: %s%s" % (server or "hidden",
         " · X-Powered-By: " + powered if powered else "")).strip(),
        "Hide version banners (Server, X-Powered-By) so attackers cannot "
        "fingerprint exact versions.", 2)

    # A06 Vulnerable and Outdated Components
    m = re.search(r"jquery[-./](\d+\.\d+\.\d+)", page, re.I)
    jq = m.group(1) if m else ("unknown" if "jquery" in page.lower() else None)
    def ver(v):
        return tuple(int(x) for x in v.split("."))
    add("A06", "jquery", "jQuery is not an end-of-life version",
        "pass" if jq is None else "warn" if jq == "unknown" else
        "fail" if ver(jq) < (3, 5, 0) else "warn" if ver(jq) < (3, 7, 0) else "pass",
        "high", "No jQuery detected." if jq is None else "jQuery %s detected." % jq,
        "Upgrade jQuery to the latest 3.7+ (pre-3.5 has known XSS CVEs) or remove it.", 6)
    m = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", page, re.I)
    gen = m.group(1) if m else ""
    add("A06", "generator", "CMS / generator version not advertised",
        "warn" if gen and re.search(r"\d", gen) else "pass", "low",
        "Generator meta: " + gen if gen else "No generator meta tag.",
        "Remove the generator meta tag and keep the CMS, themes and plugins updated.", 2)

    # A07 Identification and Authentication Failures
    add("A07", "cookie-httponly", "Cookies use HttpOnly",
        "pass" if n == 0 or c_http == n else "warn", "medium",
        "No cookies set on the homepage." if n == 0 else "%d/%d cookie(s) HttpOnly." % (c_http, n),
        "Set HttpOnly on session cookies so JavaScript cannot read them.", 3)
    add("A07", "cookie-samesite", "Cookies use SameSite",
        "pass" if n == 0 or c_same == n else "warn", "medium",
        "No cookies set on the homepage." if n == 0 else "%d/%d cookie(s) have SameSite." % (c_same, n),
        "Set SameSite=Lax (or Strict) on cookies to reduce CSRF risk.", 3)
    has_pw = bool(re.search(r"<input[^>]+type=[\"']password[\"']", page, re.I))
    add("A07", "password-form", "Password forms only over HTTPS",
        "pass" if not has_pw or is_https else "fail", "high",
        ("Password field found on a %s page." % ("HTTPS" if is_https else "HTTP"))
        if has_pw else "No password field on the homepage.",
        "Never serve or submit a password form over HTTP.", 4)
    add("A07", "mfa", "Multi-factor authentication available", "not_verified", "medium",
        "Cannot be verified from outside without an account.",
        "Offer MFA (authenticator app) for admin and user accounts.", 0)

    # A08 Software and Data Integrity Failures
    scripts = re.findall(r"(<script[^>]+src=[\"'](https?://[^\"']+)[\"'][^>]*>)", page, re.I)
    ext = [(tag, src) for tag, src in scripts if urlparse(src).hostname != fp.hostname]
    no_sri = sum(1 for tag, _ in ext if "integrity=" not in tag.lower())
    add("A08", "sri", "External scripts protected with Subresource Integrity",
        "pass" if not ext or no_sri == 0 else "warn", "medium",
        "No external scripts." if not ext else
        "%d of %d external script(s) have no integrity hash." % (no_sri, len(ext)),
        "Add integrity + crossorigin attributes to CDN scripts, or self-host them.", 4)


    # --- v2 stronger checks ---
    exposed=[x for x in ["/.env.bak","/wp-config.php.bak","/.DS_Store","/phpinfo.php","/backup.zip","/.git/config"] if extra[x]["status"]==200]
    add("A01","backup-exposure","Backup / debug files not publicly exposed",
        "fail" if exposed else "pass","critical" if exposed else "high",
        ("Exposed (status only): "+", ".join(exposed)) if exposed else "No backup/debug file returned HTTP 200.",
        "Remove backups/debug files from web root and block dotfiles.",8)
    add("A05","cors","CORS does not reflect arbitrary origins",
        "fail" if h.get("access-control-allow-origin")=="*" and h.get("access-control-allow-credentials","").lower()=="true" else "warn" if h.get("access-control-allow-origin")=="*" else "pass","high",
        "Access-Control-Allow-Origin: "+h.get("access-control-allow-origin","not set"),
        "Allow-list trusted origins; never combine * with credentials.",4)
    for hdr,title in [("cross-origin-opener-policy","COOP"),("cross-origin-resource-policy","CORP")]:
        add("A05",hdr,title+" header present","pass" if h.get(hdr) else "warn","low",
            title+": "+h.get(hdr,"missing"),"Add "+title+" to isolate the page from cross-origin attacks.",1)
    forms=re.findall(r"<form[^>]*>.*?</form>",page,re.I|re.S)
    csrf_forms=[x for x in forms if re.search(r'method=["\']post',x,re.I)]
    no_csrf=sum(1 for x in csrf_forms if not re.search(r'csrf|_token|nonce',x,re.I))
    add("A01","csrf","POST forms include anti-CSRF token signal",
        "pass" if not csrf_forms or no_csrf==0 else "warn","medium",
        "%d POST form(s), %d without visible CSRF token."%(len(csrf_forms),no_csrf),
        "Add per-session anti-CSRF tokens and SameSite cookies.",4)
    blank=len(re.findall(r'target=["\']_blank["\'](?![^>]*rel=["\'][^"\']*noopener)',page,re.I))
    add("A08","tabnabbing","target=_blank links use rel=noopener",
        "pass" if blank==0 else "warn","low","%d _blank link(s) without noopener."%blank,
        "Add rel=\"noopener noreferrer\" to target=_blank links.",2)
    add("A04","robots-sitemap","robots.txt / sitemap.xml present",
        "pass" if extra["/robots.txt"]["status"]==200 else "warn","low",
        "robots HTTP %d, sitemap HTTP %d"%(extra["/robots.txt"]["status"],extra["/sitemap.xml"]["status"]),
        "Publish robots.txt and sitemap.xml; never list secret paths in robots.",1)
    tech=[]
    for name,pat in [("WordPress","wp-content"),("Laravel","laravel"),("React","react"),("Vue","vue"),("Angular","ng-version"),("Bootstrap","bootstrap"),("Cloudflare","cloudflare")]:
        if pat in page.lower() or pat in str(h).lower(): tech.append(name)
    add("A06","fingerprint","Technology fingerprint (informational)","pass","low",
        "Detected: "+(", ".join(tech) if tech else "none obvious"),
        "Keep detected components patched; hide exact versions.",1)
    # A09 / A10 — honestly not verifiable from outside
    add("A09", "logging", "Security logging, alerting and monitoring", "not_verified", "medium",
        "Cannot be verified from outside. " + ("security.txt contact exists, which "
        "helps reports reach you." if sec_ok else "No security.txt contact was found either."),
        "Log logins, admin actions and errors centrally; alert on failures and file changes.", 0)
    add("A10", "ssrf", "SSRF resistance of URL-fetching features", "not_verified", "high",
        "Not tested: probing SSRF needs an authorized feature-level test. This "
        "scanner itself blocks private/reserved targets.",
        "Allow-list outbound URLs, block private/reserved IPs, and re-validate every redirect.", 0)

    emit(92,'Building report','Score, grade, fix list')
    score, grade, verdict, counts, sev_fail = score_findings(f)
    categories = []
    for code, name in OWASP_NAMES.items():
        items = [x for x in f if x["owasp"] == code]
        worst = "pass"
        for i in items:
            if i["status"] == "fail":
                worst = "fail"
                break
            if i["status"] == "warn":
                worst = "warn"
            elif i["status"] == "not_verified" and worst == "pass":
                worst = "not_verified"
        categories.append({"code": code, "name": name, "status": worst,
                           "checks": len(items)})
    return {
        "url": raw, "final_url": final, "status": main["status"],
        "score": score, "grade": grade, "verdict": verdict,
        "counts": counts, "failed_by_severity": sev_fail,
        "categories": categories, "findings": f,
        "inventory": inventory, "active_scan": active,
        "meta": {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": round((time.time() - started) * 1000),
            "requests": requests, "wordpress": is_wp, "engine": "python",
            "method": "ZAP-like spider + active scan mapped to OWASP Top 10 (2021): "
                      "same-host crawl, full link/form/script inventory, benign "
                      "XSS/SQLi-error/SSTI/traversal probes on discovered parameters. "
                      "No brute force, exploitation or destructive payloads. "
                      "NOT VERIFIED items are excluded from the score, never safe.",
            "disclaimer": "A one-click external scan cannot prove a site is secure. "
                          "Authenticated, injection and business-logic testing need a "
                          "full authorized audit.",
        },
    }


# ---------------------------------------------------------------- reports
STATUS_ICON = {"pass": "✅", "warn": "⚠️", "fail": "❌", "not_verified": "❔"}


def print_report(r):
    print("\nOWASP Top 10 scan — %s" % r["final_url"])
    print("Score: %d/100  Grade: %s  — %s" % (r["score"], r["grade"], r["verdict"]))
    c = r["counts"]
    print("Pass %d · Warn %d · Fail %d · Not verified %d\n"
          % (c["pass"], c["warn"], c["fail"], c["not_verified"]))
    for cat in r["categories"]:
        print("%s %s %s (%d checks)" % (STATUS_ICON[cat["status"]], cat["code"],
                                        cat["name"], cat["checks"]))
    print("\nFindings (failures first):")
    order = {"fail": 0, "warn": 1, "not_verified": 2, "pass": 3}
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    for x in sorted(r["findings"], key=lambda x: (order[x["status"]], sev[x["severity"]])):
        print("%s [%s/%s] %s\n   %s\n   Fix: %s" % (
            STATUS_ICON[x["status"]], x["owasp"], x["severity"], x["title"],
            x["evidence"], x["fix"]))
    inv = r.get("inventory") or {}
    if inv:
        c = inv["counts"]
        print("\nInventory: %(pages)d pages crawled · %(links)d links "
              "(%(internal)d internal, %(external)d external, %(broken)d broken) · "
              "%(forms)d forms · %(scripts)d scripts · %(images)d images · "
              "%(parameters)d parameters" % c)
        print("Found links:")
        for x in inv["links"][:100]:
            print("  [%s%s] %s" % (x["type"],
                  " HTTP %s" % x["status"] if x["status"] else "", x["url"]))
        if inv["forms"]:
            print("Forms:")
            for fm in inv["forms"][:20]:
                print("  %s %s inputs=%s csrf=%s" % (
                    fm["method"], fm["action"], ",".join(fm["inputs"]),
                    fm["has_csrf"]))
    print("\n" + r["meta"]["disclaimer"])


def html_report(r):
    e = html_mod.escape
    rows = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td><b>%s</b><br><small>%s</small></td>"
        "<td>%s</td></tr>" % (STATUS_ICON[x["status"]], e(x["owasp"]), e(x["severity"]),
                              e(x["title"]), e(x["evidence"]), e(x["fix"]))
        for x in r["findings"])
    cats = "".join("<li>%s %s — %s</li>" % (STATUS_ICON[c["status"]], e(c["code"]),
                                            e(c["name"])) for c in r["categories"])
    inv = r.get("inventory") or {}
    inv_html = ""
    if inv:
        link_rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                e(x["type"]), e(str(x["status"] or "—")), e(x["url"]))
            for x in inv["links"])
        form_rows = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                e(fm["method"]), e(fm["action"]), e(", ".join(fm["inputs"])),
                "yes" if fm["has_csrf"] else "no") for fm in inv["forms"])
        inv_html = ("<h2>Found links inventory (%d)</h2>"
                    "<table><tr><th>Type</th><th>Status</th><th>URL</th></tr>%s</table>"
                    "<h2>Forms (%d)</h2><table><tr><th>Method</th><th>Action</th>"
                    "<th>Inputs</th><th>CSRF</th></tr>%s</table>"
                    "<p>Pages crawled: %d · Scripts: %d · Images: %d · "
                    "Parameters: %s</p>" % (
                        len(inv["links"]), link_rows, len(inv["forms"]), form_rows,
                        inv["counts"]["pages"], inv["counts"]["scripts"],
                        inv["counts"]["images"],
                        e(", ".join(inv["parameters"]) or "none")))
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>OWASP Top 10 report — %s</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%%}td,th{border:1px solid #ccc;padding:.5rem;text-align:left;vertical-align:top}
.score{font-size:3rem;font-weight:800}</style></head><body>
<h1>OWASP Top 10 security report</h1>
<p>Target: <b>%s</b> · Scanned: %s</p>
<p class="score">%d/100 <small>Grade %s</small></p><p>%s</p>
<h2>Categories</h2><ul>%s</ul>
<h2>Findings</h2><table><tr><th></th><th>OWASP</th><th>Severity</th><th>Check</th><th>Fix</th></tr>%s</table>
%s
<p><small>%s %s</small></p>
<p><small>OWASP Top 10 Scanner (Python) by Mehedi Hasan (MehediRocks)</small></p>
</body></html>""" % (e(r["final_url"]), e(r["final_url"]), e(r["meta"]["scanned_at"]),
                      r["score"], e(r["grade"]), e(r["verdict"]), cats, rows,
                      inv_html, e(r["meta"]["method"]), e(r["meta"]["disclaimer"]))


# ---------------------------------------------------------------- web UI
_hits = defaultdict(deque)  # ip -> scan timestamps (12 / 10 min)


def rate_limited(ip):
    now = time.time()
    q = _hits[ip]
    while q and q[0] < now - 600:
        q.popleft()
    if len(q) >= 12:
        return True
    q.append(now)
    return False


FORM_PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OWASP Top 10 Scanner Pro</title><style>
*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,sans-serif;background:radial-gradient(1000px 600px at 20% -10%,#164e63,transparent),radial-gradient(900px 500px at 90% 0,#4c1d95,transparent),#070b14;color:#e5eefc}
.wrap{max-width:1080px;margin:auto;padding:42px 20px}.hero h1{font-size:clamp(34px,6vw,64px);margin:0}.hero p{color:#a8bdd8;font-size:18px}
.card{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.12);border-radius:22px;padding:24px;backdrop-filter:blur(12px);box-shadow:0 24px 70px #0008}
input[type=url]{width:100%;padding:16px;border-radius:14px;border:1px solid #355070;background:#0b1526;color:#fff;font-size:17px}
button{background:linear-gradient(135deg,#06b6d4,#8b5cf6);color:#fff;border:0;padding:15px 28px;border-radius:14px;font-weight:800;cursor:pointer;font-size:16px}
.bar{height:16px;background:#16233a;border-radius:99px;overflow:hidden}.fill{height:100%;width:0;background:linear-gradient(90deg,#22d3ee,#a78bfa,#34d399);transition:width .5s}
.log{background:#050a12;border-radius:14px;padding:14px;height:170px;overflow:auto;font-family:monospace;color:#86efac;white-space:pre-wrap}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px;margin-top:18px}.cat{padding:16px;border-radius:16px;background:#0d1930;border:1px solid #243b5c}
.score{font-size:72px;font-weight:900}.hidden{display:none}.finding{padding:14px;border-left:5px solid #64748b;background:#0d1930;border-radius:12px;margin:10px 0}
.fail{border-color:#ef4444}.warn{border-color:#f59e0b}.pass{border-color:#22c55e}.not_verified{border-color:#94a3b8}small{color:#9fb3cc}
.lock{position:fixed;inset:0;background:rgba(3,7,17,.92);display:flex;align-items:center;justify-content:center;z-index:50}
.lockbox{background:#0d1930;border:1px solid #355070;border-radius:22px;padding:34px;max-width:420px;width:92%;text-align:center}
</style></head><body>
<div id=lock class=lock><div class=lockbox><h2>🔐 Secret code required</h2>
<p><small>This scanner is private. Enter the secret code to open it.</small></p>
<input id=code type=password placeholder="Secret code" style="width:100%;padding:15px;border-radius:14px;border:1px solid #355070;background:#0b1526;color:#fff;font-size:17px;text-align:center">
<p id=lockerr style="color:#f87171"></p><button onclick="unlock()" style="width:100%">Unlock scanner</button></div></div>
<div class="wrap"><div class="hero"><h1>🛡️ OWASP Top 10 Scanner <span style="color:#22d3ee">Pro</span></h1>
<p>Real-time progress · A01–A10 · exposure sweep · headers · cookies · CSRF · CORS · fingerprint · honest NOT VERIFIED</p></div>
<div class="card"><input id=url type=url placeholder="https://jonobarta.com"><label style="display:block;margin:16px 0"><input id=auth type=checkbox> I own this site or have permission to scan it.</label>
<button id=btn onclick="start()">▶ Start live scan</button>
<div id=prog class=hidden style="margin-top:24px"><div style="display:flex;justify-content:space-between"><b id=stage>Queued</b><b id=pct>0%</b></div>
<div class=bar><div id=fill class=fill></div></div><div id=log class=log></div></div></div>
<div id=result></div><p><small>Authorized use only. Safe black-box checks, no exploitation. By Mehedi Hasan (MehediRocks)</small></p></div>
<script>
let seen=0;
async function unlock(){let r=await fetch('/api/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:code.value})});
if(r.ok){lock.style.display='none'}else{lockerr.textContent='Wrong code. Try again.'}}
code.addEventListener('keydown',e=>{if(e.key==='Enter')unlock()});
async function start(){if(!auth.checked)return alert('Tick authorization');btn.disabled=true;prog.classList.remove('hidden');log.textContent='';seen=0;
let r=await fetch('/api/jobs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:url.value,authorized:true})});
let j=await r.json(); if(!j.id){log.textContent=JSON.stringify(j);btn.disabled=false;return}
let t=setInterval(async()=>{let d=await(await fetch('/api/jobs/'+j.id)).json();
fill.style.width=d.percent+'%';pct.textContent=d.percent+'%';stage.textContent=d.stage;
d.events.slice(seen).forEach(e=>{log.textContent+=`[${e.percent}%] ${e.stage} — ${e.detail}\n`;log.scrollTop=1e9});seen=d.events.length;
if(d.status!=='running'){clearInterval(t);btn.disabled=false;if(d.error)log.textContent+='ERROR: '+d.error;else render(d.result)}},600)}
function esc(x){return String(x??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function render(r){result.innerHTML=`<div class=card style="margin-top:20px"><div class=score>${r.score}/100 <small>Grade ${r.grade}</small></div><p>${esc(r.verdict)}</p>
<p>Pass ${r.counts.pass} · Warn ${r.counts.warn} · Fail ${r.counts.fail} · Not verified ${r.counts.not_verified} · ${r.meta.requests} requests · ${r.meta.elapsed_ms}ms</p>
<button onclick="dl()">⬇ Download JSON</button> <button onclick="window.print()">🖨 Print / PDF</button>
<div class=grid>${r.categories.map(c=>`<div class=cat><b>${c.code}</b><br>${esc(c.name)}<br><small>${c.status} · ${c.checks} checks</small></div>`).join('')}</div>
<h2>Findings</h2>${r.findings.map(f=>`<div class="finding ${f.status}"><b>${f.owasp} · ${esc(f.title)}</b> <small>${f.status}/${f.severity}</small><br>${esc(f.evidence)}<br><small>Fix: ${esc(f.fix)}</small></div>`).join('')}
${r.inventory?`<h2>🔗 Found links inventory (${r.inventory.counts.links})</h2>
<p><small>${r.inventory.counts.pages} pages crawled · ${r.inventory.counts.internal} internal · ${r.inventory.counts.external} external · ${r.inventory.counts.broken} broken · ${r.inventory.counts.forms} forms · ${r.inventory.counts.scripts} scripts · ${r.inventory.counts.images} images · parameters: ${esc(r.inventory.parameters.join(', ')||'none')}</small></p>
<div class=log style="height:280px;color:#cbd5e1">${r.inventory.links.map(x=>`[${x.type}${x.status?' HTTP '+x.status:''}] ${esc(x.url)}`).join('\n')}</div>
<h3>Forms (${r.inventory.forms.length})</h3><div class=log style="height:140px;color:#cbd5e1">${r.inventory.forms.map(f=>`${f.method} ${esc(f.action)} inputs=${esc(f.inputs.join(','))} csrf=${f.has_csrf}`).join('\n')||'none'}</div>
<h3>Pages crawled</h3><div class=log style="height:140px;color:#cbd5e1">${r.inventory.pages_crawled.map(p=>`[HTTP ${p.status}] ${esc(p.url)} — ${esc(p.title)}`).join('\n')}</div>`:''}</div>`;
window._r=r}
function dl(){let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(window._r,null,2)],{type:'application/json'}));a.download='owasp-report.json';a.click()}
</script></body></html>"""



_jobs={}
_jobs_lock=threading.Lock()
_sessions=set()  # unlocked browser session tokens (memory only)

def _run_job(jid,url,auth):
    job=_jobs[jid]
    def prog(e):
        with _jobs_lock:
            job["percent"]=e["percent"]; job["stage"]=e["stage"]; job["events"].append(e)
    try:
        job["result"]=scan(url,auth,progress=prog); job["status"]="done"; job["percent"]=100; job["stage"]="Complete"
    except Exception as e:
        job["status"]="error"; job["error"]=str(e)

class Handler(BaseHTTPRequestHandler):
    def _unlocked(self):
        cookie = self.headers.get("Cookie") or ""
        m = re.search(r"owasp_gate=([0-9a-f]+)", cookie)
        return bool(m and m.group(1) in _sessions)

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8", "replace") if isinstance(body, str) else body
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _fail(self, exc):
        # A scan bug must return a readable 500, never ERR_EMPTY_RESPONSE.
        traceback.print_exc()
        msg = "Scan failed unexpectedly (%s: %s). Please retry; if it repeats, "
        msg = msg % (type(exc).__name__, exc) + "report it with the target URL."
        if self.path == "/api/scan":
            return self._send(500, json.dumps({"error": msg}), "application/json")
        return self._send(500, "<h1>Scan failed</h1><p>%s</p><p><a href='/'>Back</a></p>"
                          % html_mod.escape(msg))

    def do_GET(self):
        try:
            if self.path.startswith("/api/jobs/") and not self._unlocked():
                return self._send(401, json.dumps({"error": "Secret code required."}),
                                  "application/json")
            if self.path.startswith("/api/jobs/"):
                job=_jobs.get(self.path.rsplit("/",1)[-1])
                return self._send(200 if job else 404, json.dumps(job or {"error":"not found"}), "application/json")
            self._send(200, FORM_PAGE) if self.path == "/" else self._send(404, "Not found")
        except Exception as e:
            self._fail(e)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(max(0, min(length, 65536))).decode("utf-8", "ignore")
        if self.path == "/api/unlock":
            try:
                code = json.loads(body or "{}").get("code", "")
            except ValueError:
                code = ""
            if verify_secret_code(code):
                token = secrets.token_hex(24)
                _sessions.add(token)
                return self._send(200, json.dumps({"ok": True}), "application/json",
                                  {"Set-Cookie": "owasp_gate=%s; HttpOnly; "
                                   "SameSite=Strict; Path=/" % token})
            time.sleep(1)  # slow down guessing
            return self._send(401, json.dumps({"error": "Wrong secret code."}),
                              "application/json")
        if not self._unlocked():
            return self._send(401, json.dumps({"error": "Secret code required."}),
                              "application/json")
        if rate_limited(self.client_address[0]):
            return self._send(429, json.dumps({"error": "Rate limit reached. "
                              "Please wait a few minutes."}), "application/json")
        try:
            if self.path == "/api/jobs":
                data=json.loads(body or "{}"); jid=uuid.uuid4().hex
                _jobs[jid]={"id":jid,"status":"running","percent":0,"stage":"Queued","events":[],"result":None,"error":None}
                threading.Thread(target=_run_job,args=(jid,data.get("url",""),bool(data.get("authorized"))),daemon=True).start()
                return self._send(202,json.dumps({"id":jid}),"application/json")
            if self.path == "/api/scan":
                data = json.loads(body or "{}")
                result = scan(data.get("url", ""), bool(data.get("authorized")))
                return self._send(200, json.dumps(result), "application/json")
            if self.path == "/scan":
                form = parse_qs(body)
                result = scan(form.get("url", [""])[0],
                              form.get("authorized", [""])[0] == "1")
                return self._send(200, html_report(result))
            return self._send(404, "Not found")
        except ScanError as e:
            code = 422
            if self.path == "/api/scan":
                return self._send(code, json.dumps({"error": str(e)}), "application/json")
            return self._send(code, "<h1>Cannot scan</h1><p>%s</p><p><a href='/'>Back</a></p>"
                              % html_mod.escape(str(e)))
        except ValueError:
            return self._send(400, json.dumps({"error": "Invalid JSON."}), "application/json")
        except Exception as e:
            return self._fail(e)

    def log_message(self, *args):
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(description="OWASP Top 10 one-click scanner (Python)")
    ap.add_argument("url", nargs="?", help="site to scan, e.g. https://example.com")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you own the site or have permission to scan it (required)")
    ap.add_argument("--json", metavar="FILE", help="also write the JSON report to FILE")
    ap.add_argument("--html", metavar="FILE", help="also write the HTML report to FILE")
    ap.add_argument("--code", default=os.environ.get("OWASP_SCANNER_CODE", ""),
                    help="secret code (or set OWASP_SCANNER_CODE)")
    ap.add_argument("--serve", action="store_true", help="run the one-click web UI")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args(argv)

    if args.serve:
        server = ThreadingHTTPServer((args.host, args.port), Handler)
        print("OWASP scanner web UI: http://%s:%d/  (Ctrl+C to stop)"
              % (args.host, args.port))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    if not args.url:
        ap.print_help()
        return 2
    if not verify_secret_code(args.code):
        print("Error: secret code required. Use --code <code> or set "
              "OWASP_SCANNER_CODE.", file=sys.stderr)
        return 1
    try:
        result = scan(args.url, args.authorized)
    except ScanError as e:
        print("Error: %s" % e, file=sys.stderr)
        return 1
    except Exception as e:
        traceback.print_exc()
        print("Error: scan failed unexpectedly (%s: %s)" % (type(e).__name__, e),
              file=sys.stderr)
        return 1
    print_report(result)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
        print("\nJSON report written to " + args.json)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_report(result))
        print("HTML report written to " + args.html)
    return 0


if __name__ == "__main__":
    sys.exit(main())
