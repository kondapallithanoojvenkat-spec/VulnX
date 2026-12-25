import unittest
import socket
import ssl

from unittest.mock import patch, Mock

from backend.scanner.headers_scanner import scan_headers
from backend.scanner.safe_connection import SafeConnectionError


class HeadersScannerTests(unittest.TestCase):

    def create_response(self, status_code=200, headers=None):
        response = Mock()
        response.status_code = status_code
        response.headers = headers or {}
        return response

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_successful_scan(self, mock_safe_get):

        response = self.create_response(
            200,
            {
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=()"
            }
        )

        mock_safe_get.return_value = response

        result = scan_headers("https://localhost")

        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["total_headers"], 6)
        self.assertEqual(result["present"], 6)
        self.assertEqual(result["missing"], 0)
        self.assertEqual(result["status"], "Completed")

        response.close.assert_called_once()

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_missing_headers(self, mock_safe_get):

        response = self.create_response()
        mock_safe_get.return_value = response

        result = scan_headers("https://localhost")

        self.assertEqual(result["missing"], 6)
        self.assertEqual(result["present"], 0)

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_http_status_preserved(self, mock_safe_get):

        response = self.create_response(404)
        mock_safe_get.return_value = response

        result = scan_headers("https://localhost")

        self.assertEqual(result["http_status"], 404)

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_redirect_not_followed(self, mock_safe_get):

        response = self.create_response(302)
        mock_safe_get.return_value = response

        result = scan_headers("http://localhost")

        self.assertEqual(result["http_status"], 302)
        mock_safe_get.assert_called_once()

        kwargs = mock_safe_get.call_args.kwargs

        self.assertEqual(kwargs["timeout"], 5)

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_timeout_configured(self, mock_safe_get):

        response = self.create_response()
        mock_safe_get.return_value = response

        scan_headers("http://localhost")

        kwargs = mock_safe_get.call_args.kwargs

        self.assertEqual(kwargs["timeout"], 5)

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_user_agent_configured(self, mock_safe_get):

        response = self.create_response()
        mock_safe_get.return_value = response

        scan_headers("http://localhost")

        kwargs = mock_safe_get.call_args.kwargs

        self.assertEqual(
            kwargs["headers"]["User-Agent"],
            "VulnX-Security-Scanner/1.0"
        )

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_connection_error(self, mock_safe_get):

        mock_safe_get.side_effect = SafeConnectionError(
            "Connection failed"
        )

        result = scan_headers("http://localhost")

        self.assertEqual(result["status"], "Failed")
        self.assertEqual(result["findings"], [])
        self.assertIn("error", result)

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_timeout_error(self, mock_safe_get):

        mock_safe_get.side_effect = socket.timeout(
            "Request timed out"
        )

        result = scan_headers("http://localhost")

        self.assertEqual(result["status"], "Failed")
        self.assertIn("error", result)

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_ssl_error(self, mock_safe_get):

        mock_safe_get.side_effect = ssl.SSLError(
            "SSL failed"
        )

        result = scan_headers("https://localhost")

        self.assertEqual(result["status"], "Failed")

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_weak_configuration_count(self, mock_safe_get):

        response = self.create_response(
            200,
            {
                "Content-Security-Policy": "script-src 'unsafe-inline'",
                "X-Frame-Options": "ALLOWALL",
                "X-Content-Type-Options": "invalid"
            }
        )

        mock_safe_get.return_value = response

        result = scan_headers("https://localhost")

        self.assertGreaterEqual(
            result["weak_configurations"], 3
        )

    @patch("backend.scanner.headers_scanner.safe_get")
    def test_response_closed_after_scan(self, mock_safe_get):

        response = self.create_response()
        mock_safe_get.return_value = response

        scan_headers("http://localhost")

        response.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
