"""Unit tests (no network): SSRF guard + honest scoring.
Run: python3 -m unittest discover -s tests -v
"""
import gzip
import http.client
import json
import os
import random
import sys
import threading
import urllib.parse
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import owasp_scanner as s  # noqa: E402


def finding(status, severity="medium", weight=10):
    earned = weight if status == "pass" else (weight / 2 if status == "warn" else 0)
    return {"status": status, "severity": severity, "weight": weight,
            "earned": None if status == "not_verified" else earned}


class TestSsrfGuard(unittest.TestCase):
    def test_private_and_local_blocked(self):
        for url in ("http://127.0.0.1/", "https://localhost/", "http://10.0.0.1/",
                    "http://192.168.1.1/", "http://169.254.169.254/",
                    "https://example.com:8080/", "ftp://example.com/",
                    "https://user:pass@example.com/"):
            self.assertIsNone(s.validate_url(url), url)

    def test_public_ip_allowed(self):
        self.assertIsNotNone(s.validate_url("https://8.8.8.8/"))


class TestScoring(unittest.TestCase):
    def test_not_verified_excluded(self):
        score, grade, *_ = s.score_findings(
            [finding("pass"), finding("not_verified", "high", 0)])
        self.assertEqual((score, grade), (100, "A"))

    def test_critical_caps_at_39(self):
        score, grade, *_ = s.score_findings(
            [finding("pass"), finding("pass"), finding("fail", "critical")])
        self.assertLessEqual(score, 39)
        self.assertEqual(grade, "F")

    def test_two_high_fails_cap_at_59(self):
        score, *_ = s.score_findings(
            [finding("pass"), finding("pass"), finding("pass"),
             finding("fail", "high"), finding("fail", "high")])
        self.assertLessEqual(score, 59)

    def test_unauthorized_refused(self):
        with self.assertRaises(s.ScanError):
            s.scan("https://example.com", authorized=False)


if __name__ == "__main__":
    unittest.main()


class TestTruncatedGzip(unittest.TestCase):
    """Regression: ERR_EMPTY_RESPONSE scanning jonobarta.com (2026-12-23).

    Probe reads are capped at 1 KB; a gzipped error page arrives truncated
    and gzip.decompress() raised EOFError, killing the handler thread.
    """
    def test_truncated_gzip_decodes_prefix(self):
        random.seed(7)
        page = "".join("<p>jonobarta news %d</p>" % random.randrange(10**6)
                       for _ in range(4000))
        raw = gzip.compress(page.encode())[:1025]  # capped probe read
        out = s._decode_body(raw, "gzip", 1024)
        self.assertIn("jonobarta news", out)

    def test_corrupt_gzip_never_raises(self):
        self.assertIsInstance(s._decode_body(b"\x1f\x8bgarbage", "gzip", 1024), str)
        self.assertEqual(s._decode_body(b"", "gzip", 1024), "")


class TestHandlerNeverEmpty(unittest.TestCase):
    def _serve(self):
        srv = s.ThreadingHTTPServer(("127.0.0.1", 0), s.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, srv.server_address[1]

    def test_scan_crash_returns_500_not_empty(self):
        orig = s.scan
        s.scan = lambda *a: (_ for _ in ()).throw(RuntimeError("boom"))
        srv, port = self._serve()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/scan",
                         urllib.parse.urlencode(
                             {"url": "https://jonobarta.com", "authorized": "1"}),
                         {"Content-Type": "application/x-www-form-urlencoded"})
            resp = conn.getresponse()
            body = resp.read().decode()
            self.assertEqual(resp.status, 500)
            self.assertIn("Scan failed", body)
        finally:
            s.scan = orig
            srv.shutdown()

    def test_form_and_api_error_return_bodies(self):
        srv, port = self._serve()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn("OWASP", resp.read().decode())
            conn.request("POST", "/api/scan",
                         json.dumps({"url": "https://127.0.0.1", "authorized": True}),
                         {"Content-Type": "application/json"})
            resp = conn.getresponse()
            self.assertIn(resp.status, (400, 422))
            self.assertIn("error", json.loads(resp.read()))
        finally:
            srv.shutdown()

class TestProgressJobs(unittest.TestCase):
    def test_progress_emitted(self):
        events=[]
        try: s.scan("https://127.0.0.1",True,progress=events.append)
        except s.ScanError: pass
        self.assertTrue(events and events[0]["percent"]==2)
    def test_ui_has_live_progress(self):
        self.assertIn("/api/jobs",s.FORM_PAGE); self.assertIn("Start live scan",s.FORM_PAGE)
