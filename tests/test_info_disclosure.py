import unittest

from unittest.mock import Mock, patch

from backend.scanner.info_disclosure_scanner import (
    check_information_headers,
    check_debug_information,
    check_internal_paths,
    check_internal_ip_addresses,
    check_directory_listing,
    check_html_comments,
    read_response_body,
    scan_information_disclosure,
    MAX_RESPONSE_SIZE,
)

from backend.scanner.safe_connection import SafeConnectionError


class InformationDisclosureTests(unittest.TestCase):

    def test_header_disclosure(self):
        findings = check_information_headers({
            "Server": "DemoServer/1.0",
            "X-Powered-By": "DemoFramework"
        })

        self.assertEqual(len(findings), 2)

    def test_debug_information(self):
        findings = check_debug_information(
            "Traceback (most recent call last)"
        )

        self.assertTrue(findings)

    def test_database_error(self):
        findings = check_debug_information(
            "SQLSTATE[42000]: Database error"
        )

        self.assertTrue(findings)

    def test_internal_windows_path(self):
        findings = check_internal_paths(
            r"C:\Users\Admin\project\app.py"
        )

        self.assertTrue(findings)

    def test_internal_linux_path(self):
        findings = check_internal_paths(
            "/var/www/html/app.py"
        )

        self.assertTrue(findings)

    def test_private_ip(self):
        findings = check_internal_ip_addresses(
            "Internal server: 192.168.1.100"
        )

        self.assertTrue(findings)

    def test_directory_listing(self):
        findings = check_directory_listing(
            "<h1>Index of /</h1>"
        )

        self.assertTrue(findings)

    def test_sensitive_html_comment(self):
        findings = check_html_comments(
            "<!-- password configuration -->"
        )

        self.assertTrue(findings)

    def test_clean_html_comment(self):
        findings = check_html_comments(
            "<!-- Welcome to the website -->"
        )

        self.assertEqual(findings, [])

    def test_empty_headers(self):
        findings = check_information_headers({})

        self.assertEqual(findings, [])

    def test_response_body_size_limit(self):
        response = Mock()
        response.encoding = "utf-8"
        response.iter_content.return_value = [
            b"A" * (MAX_RESPONSE_SIZE + 100)
        ]

        body = read_response_body(response)

        self.assertEqual(
            len(body.encode("utf-8")),
            MAX_RESPONSE_SIZE
        )

    @patch("backend.scanner.info_disclosure_scanner.safe_get")
    def test_successful_scan(self, mock_safe_get):

        response = Mock()
        response.headers = {"Content-Type": "text/html"}
        response.status_code = 200
        response.encoding = "utf-8"
        response.iter_content.return_value = [
            b"Clean page"
        ]

        mock_safe_get.return_value = response

        result = scan_information_disclosure(
            "http://127.0.0.1:5000"
        )

        self.assertEqual(result["status"], "Completed")
        response.close.assert_called_once()

    @patch("backend.scanner.info_disclosure_scanner.safe_get")
    def test_connection_error(self, mock_safe_get):

        mock_safe_get.side_effect = SafeConnectionError(
            "Connection failed"
        )

        result = scan_information_disclosure(
            "http://127.0.0.1:5000"
        )

        self.assertEqual(result["status"], "Failed")

    @patch("backend.scanner.info_disclosure_scanner.safe_get")
    def test_redirects_disabled(self, mock_safe_get):

        response = Mock()
        response.headers = {"Content-Type": "image/png"}
        response.status_code = 200

        mock_safe_get.return_value = response

        scan_information_disclosure(
            "http://127.0.0.1:5000"
        )

        # safe_get does not follow redirects.
        self.assertNotIn(
            "allow_redirects",
            mock_safe_get.call_args.kwargs
        )

    @patch("backend.scanner.info_disclosure_scanner.safe_get")
    def test_binary_content_not_read(self, mock_safe_get):

        response = Mock()
        response.headers = {"Content-Type": "image/png"}
        response.status_code = 200

        mock_safe_get.return_value = response

        scan_information_disclosure(
            "http://127.0.0.1:5000"
        )

        response.iter_content.assert_not_called()
        response.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
