import unittest
import socket
import ssl

from unittest.mock import Mock, patch

from backend.scanner.cookie_scanner import analyze_cookies, scan_cookies
from backend.scanner.safe_connection import SafeConnectionError


class CookieScannerTests(unittest.TestCase):

    def create_cookie(
        self,
        name="session",
        secure=True,
        expires=123456789,
        rest=None
    ):
        cookie = Mock()
        cookie.name = name
        cookie.secure = secure
        cookie.expires = expires
        cookie._rest = rest or {}

        return cookie

    def create_response(self, cookies=None):

        response = Mock()
        response.cookies = cookies or []

        return response

    def test_no_cookies(self):

        response = self.create_response()

        self.assertEqual(analyze_cookies(response), [])

    def test_missing_secure_attribute(self):

        cookie = self.create_cookie(
            secure=False,
            rest={"HttpOnly": None, "SameSite": "Lax"}
        )

        findings = analyze_cookies(
            self.create_response([cookie])
        )

        self.assertTrue(any(
            item["issue"] == "Missing Secure Attribute"
            for item in findings
        ))

    def test_missing_httponly_attribute(self):

        cookie = self.create_cookie(
            rest={"SameSite": "Lax"}
        )

        findings = analyze_cookies(
            self.create_response([cookie])
        )

        self.assertTrue(any(
            item["issue"] == "Missing HttpOnly Attribute"
            for item in findings
        ))

    def test_missing_samesite_attribute(self):

        cookie = self.create_cookie(
            rest={"HttpOnly": None}
        )

        findings = analyze_cookies(
            self.create_response([cookie])
        )

        self.assertTrue(any(
            item["issue"] == "Missing SameSite Attribute"
            for item in findings
        ))

    def test_session_cookie_detection(self):

        cookie = self.create_cookie(
            expires=None,
            rest={
                "HttpOnly": None,
                "SameSite": "Lax"
            }
        )

        findings = analyze_cookies(
            self.create_response([cookie])
        )

        self.assertTrue(any(
            item["issue"] == "Session Cookie"
            for item in findings
        ))

    def test_invalid_samesite_attribute(self):

        cookie = self.create_cookie(
            rest={
                "HttpOnly": None,
                "SameSite": "Invalid"
            }
        )

        findings = analyze_cookies(
            self.create_response([cookie])
        )

        self.assertTrue(any(
            item["issue"] == "Invalid SameSite Attribute"
            for item in findings
        ))

    def test_samesite_none_without_secure(self):

        cookie = self.create_cookie(
            secure=False,
            rest={
                "HttpOnly": None,
                "SameSite": "None"
            }
        )

        findings = analyze_cookies(
            self.create_response([cookie])
        )

        self.assertTrue(any(
            item["issue"] == "SameSite None Without Secure"
            for item in findings
        ))

    @patch("backend.scanner.cookie_scanner.safe_get")
    def test_successful_scan(self, mock_safe_get):

        response = self.create_response()

        mock_safe_get.return_value = response

        result = scan_cookies("http://127.0.0.1:5000")

        self.assertEqual(result["status"], "Completed")
        self.assertEqual(result["cookies_found"], 0)

        response.close.assert_called_once()

    @patch("backend.scanner.cookie_scanner.safe_get")
    def test_connection_error(self, mock_safe_get):

        mock_safe_get.side_effect = SafeConnectionError(
            "Connection failed"
        )

        result = scan_cookies("http://127.0.0.1:5000")

        self.assertEqual(result["status"], "Failed")
        self.assertEqual(result["cookies_found"], 0)

    @patch("backend.scanner.cookie_scanner.safe_get")
    def test_timeout(self, mock_safe_get):

        mock_safe_get.side_effect = socket.timeout(
            "Request timed out"
        )

        result = scan_cookies("http://127.0.0.1:5000")

        self.assertEqual(result["status"], "Failed")

    @patch("backend.scanner.cookie_scanner.safe_get")
    def test_ssl_error(self, mock_safe_get):

        mock_safe_get.side_effect = ssl.SSLError(
            "SSL failed"
        )

        result = scan_cookies("https://localhost")

        self.assertEqual(result["status"], "Failed")

    @patch("backend.scanner.cookie_scanner.safe_get")
    def test_timeout_configured(self, mock_safe_get):

        mock_safe_get.return_value = self.create_response()

        scan_cookies("http://localhost")

        kwargs = mock_safe_get.call_args.kwargs

        self.assertEqual(kwargs["timeout"], 5)

    @patch("backend.scanner.cookie_scanner.safe_get")
    def test_user_agent_configured(self, mock_safe_get):

        mock_safe_get.return_value = self.create_response()

        scan_cookies("http://localhost")

        kwargs = mock_safe_get.call_args.kwargs

        self.assertEqual(
            kwargs["headers"]["User-Agent"],
            "VulnX-Security-Scanner/1.0"
        )

    def test_invalid_url(self):

        result = scan_cookies("ftp://localhost")

        self.assertEqual(result["status"], "Failed")


if __name__ == "__main__":
    unittest.main()
