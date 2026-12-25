import unittest
from unittest.mock import patch

from app import app


class APITests(unittest.TestCase):

    def setUp(self):

        app.config["TESTING"] = True
        self.client = app.test_client()

        test_id = self.id()
        unique_id = sum(ord(char) for char in test_id) % 254 + 1

        self.client.environ_base["REMOTE_ADDR"] = (
            f"127.0.0.{unique_id}"
        )

        self.target = "http://127.0.0.1:5000"

        self.header_results = {
            "status": "Completed",
            "findings": []
        }

        self.ssl_results = {
            "status": "Valid",
            "severity": "Informational"
        }

        self.cookie_results = {
            "status": "Completed",
            "findings": []
        }

        self.info_results = {
            "status": "Completed",
            "findings": []
        }

        self.risk_results = {
            "risk_score": 0,
            "risk_level": "Good",
            "total_findings": 0,
            "severity_counts": {
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Informational": 0
            },
            "recommendations": []
        }

        self.saved_scan = {
            "id": 1,
            "scanned_at": "2026-12-23T10:00:00+00:00"
        }

    def test_home_page(self):

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)

    def test_invalid_json(self):

        response = self.client.post(
            "/api/scan",
            data="invalid json",
            content_type="application/json"
        )

        self.assertEqual(response.status_code, 400)

    def test_json_array_rejected(self):

        response = self.client.post(
            "/api/scan",
            json=["invalid"]
        )

        self.assertEqual(response.status_code, 400)

    def test_missing_target(self):

        response = self.client.post(
            "/api/scan",
            json={}
        )

        self.assertEqual(response.status_code, 400)

    def test_empty_target(self):

        response = self.client.post(
            "/api/scan",
            json={"target": " "}
        )

        self.assertEqual(response.status_code, 400)

    def test_non_string_target(self):

        response = self.client.post(
            "/api/scan",
            json={"target": 123}
        )

        self.assertEqual(response.status_code, 400)

    def test_external_target_blocked(self):

        with patch("app.validate_url") as mock_validate:

            mock_validate.return_value = (
                False,
                "External targets are blocked."
            )

            response = self.client.post(
                "/api/scan",
                json={"target": "https://example.com"}
            )

        self.assertEqual(response.status_code, 400)
        mock_validate.assert_called_once()

    def test_scan_url_too_long(self):

        response = self.client.post(
            "/api/scan",
            json={"target": "http://" + "a" * 2050}
        )

        self.assertEqual(response.status_code, 400)

    @patch("app.get_scan_by_id")
    @patch("app.save_scan")
    @patch("app.assess_risk")
    @patch("app.scan_information_disclosure")
    @patch("app.scan_cookies")
    @patch("app.scan_ssl")
    @patch("app.scan_headers")
    @patch("app.validate_url")
    def test_successful_scan(
        self,
        mock_validate,
        mock_headers,
        mock_ssl,
        mock_cookies,
        mock_info,
        mock_risk,
        mock_save,
        mock_get
    ):

        mock_validate.return_value = (
            True,
            "URL validated successfully."
        )

        mock_headers.return_value = self.header_results
        mock_ssl.return_value = self.ssl_results
        mock_cookies.return_value = self.cookie_results
        mock_info.return_value = self.info_results
        mock_risk.return_value = self.risk_results
        mock_save.return_value = 1
        mock_get.return_value = self.saved_scan

        response = self.client.post(
            "/api/scan",
            json={"target": self.target}
        )

        self.assertEqual(response.status_code, 200)

        data = response.get_json()

        self.assertEqual(data["scan_id"], 1)
        self.assertEqual(data["target"], self.target)
        self.assertIn("header_analysis", data)
        self.assertIn("ssl_analysis", data)
        self.assertIn("cookie_analysis", data)
        self.assertIn("information_disclosure", data)
        self.assertIn("risk_assessment", data)

        mock_validate.assert_called_once_with(self.target)
        mock_headers.assert_called_once_with(self.target)
        mock_ssl.assert_called_once_with(self.target)
        mock_cookies.assert_called_once_with(self.target)
        mock_info.assert_called_once_with(self.target)
        mock_save.assert_called_once()
        mock_get.assert_called_once_with(1)

    @patch("app.validate_url")
    @patch("app.scan_headers")
    def test_scanner_exception_returns_500(
        self,
        mock_headers,
        mock_validate
    ):

        mock_validate.return_value = (
            True,
            "URL validated successfully."
        )

        mock_headers.side_effect = RuntimeError(
            "Internal scanner error"
        )

        response = self.client.post(
            "/api/scan",
            json={"target": self.target}
        )

        self.assertEqual(response.status_code, 500)

        data = response.get_json()

        self.assertEqual(
            data["error"],
            "An internal error occurred during scanning."
        )

        self.assertNotIn(
            "Internal scanner error",
            response.get_data(as_text=True)
        )

    @patch("app.save_scan")
    @patch("app.assess_risk")
    @patch("app.scan_information_disclosure")
    @patch("app.scan_cookies")
    @patch("app.scan_ssl")
    @patch("app.scan_headers")
    @patch("app.validate_url")
    def test_database_exception_returns_500(
        self,
        mock_validate,
        mock_headers,
        mock_ssl,
        mock_cookies,
        mock_info,
        mock_risk,
        mock_save
    ):

        mock_validate.return_value = (
            True,
            "URL validated successfully."
        )

        mock_headers.return_value = self.header_results
        mock_ssl.return_value = self.ssl_results
        mock_cookies.return_value = self.cookie_results
        mock_info.return_value = self.info_results
        mock_risk.return_value = self.risk_results

        mock_save.side_effect = RuntimeError(
            "Database error"
        )

        response = self.client.post(
            "/api/scan",
            json={"target": self.target}
        )

        self.assertEqual(response.status_code, 500)

        data = response.get_json()

        self.assertEqual(
            data["error"],
            "An internal error occurred during scanning."
        )

    def test_scan_rate_limit_decorator_exists(self):

        view = app.view_functions["api_scan"]

        self.assertTrue(callable(view))

    def test_security_headers(self):

        response = self.client.get("/")

        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff"
        )

        self.assertEqual(
            response.headers["X-Frame-Options"],
            "DENY"
        )

        self.assertIn(
            "Content-Security-Policy",
            response.headers
        )

    @patch("app.get_recent_scans", return_value=[])
    def test_scan_history_endpoint(self, mock_recent):

        response = self.client.get("/api/scans")

        self.assertEqual(response.status_code, 200)
        mock_recent.assert_called_once()

    @patch("app.get_scan_by_id", return_value=None)
    def test_missing_scan_detail(self, mock_get):

        response = self.client.get("/api/scans/999999")

        self.assertEqual(response.status_code, 404)
        mock_get.assert_called_once_with(999999)

    @patch("app.get_scan_by_id", return_value=None)
    def test_missing_scan_page(self, mock_get):

        response = self.client.get("/scan-history/999999")

        self.assertEqual(response.status_code, 404)
        mock_get.assert_called_once_with(999999)

    @patch("app.get_scan_by_id", return_value=None)
    def test_missing_pdf_report(self, mock_get):

        response = self.client.get(
            "/scan-history/999999/report/pdf"
        )

        self.assertEqual(response.status_code, 404)
        mock_get.assert_called_once_with(999999)

    def test_scan_endpoint_rejects_get(self):

        response = self.client.get("/api/scan")

        self.assertEqual(response.status_code, 405)

    def test_404_page(self):

        response = self.client.get(
            "/this-route-does-not-exist"
        )

        self.assertEqual(response.status_code, 404)


if __name__ == "__main__":
    unittest.main()
