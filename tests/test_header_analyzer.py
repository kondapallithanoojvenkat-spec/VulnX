import unittest

from backend.scanner.header_analyzer import analyze_headers


class HeaderAnalyzerTests(unittest.TestCase):

    def test_missing_csp(self):
        findings = analyze_headers({})
        csp = next(f for f in findings if f["header"] == "Content-Security-Policy")
        self.assertEqual(csp["status"], "Missing")

    def test_unsafe_inline_csp(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"
        }
        findings = analyze_headers(headers)
        csp = next(f for f in findings if f["header"] == "Content-Security-Policy")
        self.assertEqual(csp["status"], "Weak Configuration")

    def test_unsafe_eval_csp(self):
        headers = {
            "Content-Security-Policy": "script-src 'unsafe-eval'"
        }
        findings = analyze_headers(headers)
        csp = next(f for f in findings if f["header"] == "Content-Security-Policy")
        self.assertEqual(csp["status"], "Weak Configuration")

    def test_missing_hsts(self):
        findings = analyze_headers({}, scheme="https")
        hsts = next(f for f in findings if f["header"] == "Strict-Transport-Security")
        self.assertEqual(hsts["status"], "Missing")

    def test_hsts_not_applicable_for_http(self):
        findings = analyze_headers({}, scheme="http")
        hsts = next(f for f in findings if f["header"] == "Strict-Transport-Security")
        self.assertEqual(hsts["status"], "Not Applicable")

    def test_hsts_max_age_zero(self):
        headers = {
            "Strict-Transport-Security": "max-age=0"
        }
        findings = analyze_headers(headers, scheme="https")
        hsts = next(f for f in findings if f["header"] == "Strict-Transport-Security")
        self.assertEqual(hsts["status"], "Weak Configuration")
        self.assertEqual(hsts["severity"], "Medium")

    def test_valid_hsts(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
        }
        findings = analyze_headers(headers, scheme="https")
        hsts = next(f for f in findings if f["header"] == "Strict-Transport-Security")
        self.assertEqual(hsts["status"], "Present")

    def test_missing_x_frame_options(self):
        findings = analyze_headers({})
        item = next(f for f in findings if f["header"] == "X-Frame-Options")
        self.assertEqual(item["status"], "Missing")

    def test_invalid_x_frame_options(self):
        headers = {"X-Frame-Options": "ALLOWALL"}
        findings = analyze_headers(headers)
        item = next(f for f in findings if f["header"] == "X-Frame-Options")
        self.assertEqual(item["status"], "Weak Configuration")

    def test_valid_x_frame_options(self):
        headers = {"X-Frame-Options": "DENY"}
        findings = analyze_headers(headers)
        item = next(f for f in findings if f["header"] == "X-Frame-Options")
        self.assertEqual(item["status"], "Present")

    def test_missing_x_content_type_options(self):
        findings = analyze_headers({})
        item = next(f for f in findings if f["header"] == "X-Content-Type-Options")
        self.assertEqual(item["status"], "Missing")

    def test_valid_x_content_type_options(self):
        headers = {"X-Content-Type-Options": "nosniff"}
        findings = analyze_headers(headers)
        item = next(f for f in findings if f["header"] == "X-Content-Type-Options")
        self.assertEqual(item["status"], "Present")

    def test_invalid_x_content_type_options(self):
        headers = {"X-Content-Type-Options": "invalid"}
        findings = analyze_headers(headers)
        item = next(f for f in findings if f["header"] == "X-Content-Type-Options")
        self.assertEqual(item["status"], "Weak Configuration")

    def test_weak_referrer_policy(self):
        headers = {"Referrer-Policy": "unsafe-url"}
        findings = analyze_headers(headers)
        item = next(f for f in findings if f["header"] == "Referrer-Policy")
        self.assertEqual(item["status"], "Needs Review")

    def test_valid_referrer_policy(self):
        headers = {"Referrer-Policy": "strict-origin-when-cross-origin"}
        findings = analyze_headers(headers)
        item = next(f for f in findings if f["header"] == "Referrer-Policy")
        self.assertEqual(item["status"], "Present")

    def test_missing_permissions_policy(self):
        findings = analyze_headers({})
        item = next(f for f in findings if f["header"] == "Permissions-Policy")
        self.assertEqual(item["status"], "Missing")

    def test_present_permissions_policy(self):
        headers = {"Permissions-Policy": "camera=(), microphone=()"}
        findings = analyze_headers(headers)
        item = next(f for f in findings if f["header"] == "Permissions-Policy")
        self.assertEqual(item["status"], "Present")


if __name__ == "__main__":
    unittest.main()
