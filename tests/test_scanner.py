"""Unit tests (no network): SSRF guard + honest scoring.
Run: python3 -m unittest discover -s tests -v
"""
import os
import sys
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
