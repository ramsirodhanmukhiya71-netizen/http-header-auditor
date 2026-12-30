import http.server
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import header_audit as ha  # noqa: E402

HARDENED_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Server": "static",
}


class AnalyzeTests(unittest.TestCase):
    def by_check(self, findings):
        return {f.check: f for f in findings}

    def test_hardened_headers_score_100(self):
        findings = ha.analyze(HARDENED_HEADERS, set_cookie=["sid=abc; Secure; HttpOnly; SameSite=Lax"], scheme="https")
        self.assertTrue(all(f.status == "PASS" for f in findings), [(f.check, f.status) for f in findings])
        self.assertEqual(ha.score_findings(findings), (100, "A"))

    def test_missing_everything_fails(self):
        findings = ha.analyze({}, set_cookie=[], scheme="https")
        checks = self.by_check(findings)
        for name in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"):
            self.assertEqual(checks[name].status, "FAIL", name)
        self.assertEqual(checks["Referrer-Policy"].status, "WARN")
        self.assertEqual(checks["Permissions-Policy"].status, "WARN")
        self.assertEqual(checks["Cookies"].status, "INFO")
        score, grade = ha.score_findings(findings)
        self.assertLess(score, 60)
        self.assertEqual(grade, "F")

    def test_hsts_short_max_age_is_warning(self):
        headers = dict(HARDENED_HEADERS, **{"Strict-Transport-Security": "max-age=300"})
        self.assertEqual(self.by_check(ha.analyze(headers))["Strict-Transport-Security"].status, "WARN")

    def test_hsts_ignored_for_plain_http(self):
        findings = ha.analyze(HARDENED_HEADERS, scheme="http")
        self.assertEqual(self.by_check(findings)["Strict-Transport-Security"].status, "INFO")

    def test_permissive_csp_is_warning(self):
        headers = dict(HARDENED_HEADERS, **{"Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'"})
        f = self.by_check(ha.analyze(headers))["Content-Security-Policy"]
        self.assertEqual(f.status, "WARN")
        self.assertIn("unsafe-inline", f.detail)

    def test_x_frame_options_covered_by_csp(self):
        headers = dict(HARDENED_HEADERS)
        del headers["X-Frame-Options"]
        self.assertEqual(self.by_check(ha.analyze(headers))["X-Frame-Options"].status, "PASS")

    def test_cookie_missing_secure_fails(self):
        findings = ha.analyze(HARDENED_HEADERS, set_cookie=["session=xyz; HttpOnly; SameSite=Lax"], scheme="https")
        f = self.by_check(findings)["Cookies"]
        self.assertEqual(f.status, "FAIL")
        self.assertIn("Secure", f.detail)
        self.assertIn("session", f.detail)

    def test_cookie_flags_checked_per_cookie(self):
        cookies = ["ok=1; Secure; HttpOnly; SameSite=Strict", "prefs=2; Secure"]
        f = self.by_check(ha.analyze(HARDENED_HEADERS, set_cookie=cookies))["Cookies"]
        self.assertEqual(f.status, "WARN")
        self.assertIn("prefs", f.detail)
        self.assertIn("HttpOnly", f.detail)
        self.assertIn("SameSite", f.detail)

    def test_server_version_banner_is_warning(self):
        headers = dict(HARDENED_HEADERS, Server="nginx/1.24.0")
        f = self.by_check(ha.analyze(headers))["Technology disclosure"]
        self.assertEqual(f.status, "WARN")
        self.assertIn("nginx/1.24.0", f.detail)

    def test_score_grades(self):
        self.assertEqual(ha.score_findings([ha.Finding("a", "WARN", ""), ha.Finding("b", "PASS", "")]), (75, "C"))
        self.assertEqual(ha.score_findings([ha.Finding("a", "PASS", ""), ha.Finding("b", "PASS", "")]), (100, "A"))
        self.assertEqual(ha.score_findings([ha.Finding("a", "INFO", "")]), (100, "A"))


class _Handler(http.server.BaseHTTPRequestHandler):
    mode = "good"
    secure_cookie = "sid=abc; Secure; HttpOnly; SameSite=Lax"

    def log_message(self, *args):
        return

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        headers = dict(HARDENED_HEADERS) if self.mode == "good" else {}
        for k, v in headers.items():
            self.send_header(k, v)
        if self.mode == "good":
            self.send_header("Set-Cookie", self.secure_cookie)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")


class FetchAndReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _reset(self):
        _Handler.mode = "good"
        _Handler.secure_cookie = "sid=abc; Secure; HttpOnly; SameSite=Lax"

    def test_fetch_captures_status_headers_and_cookies(self):
        self._reset()
        info = ha.fetch_headers(f"http://127.0.0.1:{self.port}/", timeout=5)
        self.assertEqual(info.status, 200)
        self.assertEqual(info.scheme, "http")
        self.assertIn("x-frame-options", {k.lower() for k in info.headers})
        self.assertEqual(len(info.set_cookie), 1)

    def test_fetch_bare_response_has_no_headers(self):
        self._reset()
        _Handler.mode = "bare"
        info = ha.fetch_headers(f"http://127.0.0.1:{self.port}/", timeout=5)
        findings = ha.analyze(info.headers, info.set_cookie, scheme=info.scheme)
        checks = {f.check: f.status for f in findings}
        self.assertEqual(checks["Content-Security-Policy"], "FAIL")
        self.assertEqual(checks["Cookies"], "INFO")
        self.assertNotEqual(ha.score_findings(findings)[1], "A")

    def test_fetch_follows_redirect(self):
        self._reset()
        info = ha.fetch_headers(f"http://127.0.0.1:{self.port}/redirect", timeout=5)
        self.assertTrue(info.final_url.endswith("/"))

    def test_fetch_error_for_unreachable_host(self):
        with self.assertRaises(ha.FetchError):
            ha.fetch_headers("http://127.0.0.1:1/", timeout=2)

    def test_report_and_json_output(self):
        self._reset()
        info = ha.fetch_headers(f"http://127.0.0.1:{self.port}/", timeout=5)
        findings = ha.analyze(info.headers, info.set_cookie, scheme="https")
        score, grade = ha.score_findings(findings)
        report = ha.format_report(info, findings, score, grade)
        self.assertIn("HTTP Security Header Audit", report)
        self.assertIn("[PASS] X-Content-Type-Options", report)
        self.assertIn("Score", report)
        self.assertIn("Grade A", report)

        out = tempfile.mktemp(suffix=".json")
        try:
            rc = ha.main([f"http://127.0.0.1:{self.port}/", "--json", out, "--timeout", "5"])
            self.assertEqual(rc, 0)
            import json
            data = json.loads(Path(out).read_text(encoding="utf-8"))
            self.assertIn("score", data)
            self.assertEqual(data["status"], 200)
            self.assertTrue(any(f["check"] == "Cookies" for f in data["findings"]))
        finally:
            import os
            if os.path.exists(out):
                os.remove(out)


if __name__ == "__main__":
    unittest.main()
