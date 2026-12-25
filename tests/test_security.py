import unittest

from app import app


class SecurityTests(unittest.TestCase):

    def setUp(self):

        app.config["TESTING"] = True

        self.client = app.test_client()

        test_id = self.id()
        unique_id = sum(ord(char) for char in test_id) % 254 + 1

        self.client.environ_base["REMOTE_ADDR"] = (
            f"127.0.0.{unique_id}"
        )

    def test_dashboard_loads(self):

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)

    def test_invalid_json_rejected(self):

        response = self.client.post(
            "/api/scan",
            data="invalid",
            content_type="application/json"
        )

        self.assertEqual(response.status_code, 400)

    def test_json_array_rejected(self):

        response = self.client.post(
            "/api/scan",
            json=["invalid"]
        )

        self.assertEqual(response.status_code, 400)

    def test_empty_target_rejected(self):

        response = self.client.post(
            "/api/scan",
            json={"target": ""}
        )

        self.assertEqual(response.status_code, 400)

    def test_external_target_blocked(self):

        response = self.client.post(
            "/api/scan",
            json={"target": "https://example.com"}
        )

        self.assertEqual(response.status_code, 400)

    def test_security_headers(self):

        response = self.client.get("/")

        expected_headers = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin"
        }

        for header, expected_value in expected_headers.items():

            self.assertEqual(
                response.headers.get(header),
                expected_value
            )

        self.assertIn(
            "Content-Security-Policy",
            response.headers
        )

    def test_security_headers_on_404(self):

        response = self.client.get(
            "/this-page-does-not-exist"
        )

        self.assertEqual(response.status_code, 404)

        self.assertEqual(
            response.headers.get("X-Content-Type-Options"),
            "nosniff"
        )

    def test_404_page(self):

        response = self.client.get(
            "/this-page-does-not-exist"
        )

        self.assertEqual(response.status_code, 404)

    def test_scan_endpoint_rejects_get(self):

        response = self.client.get("/api/scan")

        self.assertEqual(response.status_code, 405)

    def test_scan_endpoint_rejects_put(self):

        response = self.client.put(
            "/api/scan",
            json={"target": "http://localhost"}
        )

        self.assertEqual(response.status_code, 405)


if __name__ == "__main__":
    unittest.main()
