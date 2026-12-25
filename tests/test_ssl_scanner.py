import unittest
import ssl

from unittest.mock import patch, MagicMock
from datetime import datetime, timezone, timedelta

from backend.scanner.ssl_scanner import scan_ssl


class SSLScannerTests(unittest.TestCase):

    def create_certificate(self, days=365):

        now = datetime.now(timezone.utc)

        return {
            "notBefore": (
                now - timedelta(days=1)
            ).strftime("%b %d %H:%M:%S %Y GMT"),

            "notAfter": (
                now + timedelta(days=days)
            ).strftime("%b %d %H:%M:%S %Y GMT"),

            "issuer": ((("commonName", "Test CA"),),),
            "subject": ((("commonName", "localhost"),),)
        }

    def mock_successful_connection(self, certificate):

        secure_socket = MagicMock()

        secure_socket.getpeercert.return_value = certificate
        secure_socket.version.return_value = "TLSv1.3"
        secure_socket.cipher.return_value = (
            "AES256", "TLSv1.3", 256
        )

        return secure_socket

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_valid_certificate(
        self,
        mock_resolve,
        mock_connect
    ):

        certificate = self.create_certificate()

        mock_resolve.return_value = ["127.0.0.1"]
        mock_connect.return_value = self.mock_successful_connection(
            certificate
        )

        result = scan_ssl("https://localhost")

        self.assertEqual(result["status"], "Valid")
        self.assertEqual(result["tls_version"], "TLSv1.3")
        self.assertEqual(result["cipher"], "AES256")

        mock_resolve.assert_called_once_with("localhost", 443)
        mock_connect.assert_called_once_with(
            "localhost", 443, "127.0.0.1"
        )

    def test_non_https_target(self):

        result = scan_ssl("http://localhost")

        self.assertEqual(result["status"], "Not HTTPS")

    def test_invalid_url(self):

        result = scan_ssl("https:///")

        self.assertEqual(result["status"], "Invalid URL")

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_connection_failure(
        self,
        mock_resolve,
        mock_connect
    ):

        mock_resolve.return_value = ["127.0.0.1"]
        mock_connect.side_effect = OSError("Connection refused")

        result = scan_ssl("https://localhost")

        self.assertEqual(result["status"], "Connection Failed")

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_timeout_error(
        self,
        mock_resolve,
        mock_connect
    ):

        mock_resolve.return_value = ["127.0.0.1"]
        mock_connect.side_effect = TimeoutError(
            "Connection timed out"
        )

        result = scan_ssl("https://localhost")

        self.assertEqual(result["status"], "Connection Failed")

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_ssl_connection_error(
        self,
        mock_resolve,
        mock_connect
    ):

        mock_resolve.return_value = ["127.0.0.1"]
        mock_connect.side_effect = ssl.SSLError(
            "SSL handshake failed"
        )

        result = scan_ssl("https://localhost")

        self.assertEqual(result["status"], "Connection Failed")

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_invalid_port(
        self,
        mock_resolve,
        mock_connect
    ):

        result = scan_ssl("https://localhost:99999")

        self.assertEqual(result["status"], "Connection Failed")
        mock_resolve.assert_not_called()
        mock_connect.assert_not_called()

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_expiring_certificate(
        self,
        mock_resolve,
        mock_connect
    ):

        certificate = self.create_certificate(days=15)

        mock_resolve.return_value = ["127.0.0.1"]
        mock_connect.return_value = self.mock_successful_connection(
            certificate
        )

        result = scan_ssl("https://localhost")

        self.assertEqual(result["status"], "Expiring Soon")
        self.assertEqual(result["severity"], "Medium")

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_expired_certificate(
        self,
        mock_resolve,
        mock_connect
    ):

        certificate = self.create_certificate(days=-10)

        mock_resolve.return_value = ["127.0.0.1"]
        mock_connect.return_value = self.mock_successful_connection(
            certificate
        )

        result = scan_ssl("https://localhost")

        self.assertEqual(result["status"], "Expired")
        self.assertEqual(result["severity"], "High")

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_certificate_verification_failure(
        self,
        mock_resolve,
        mock_connect
    ):

        mock_resolve.return_value = ["127.0.0.1"]

        mock_connect.side_effect = ssl.SSLCertVerificationError(
            "Certificate verification failed"
        )

        result = scan_ssl("https://localhost")

        self.assertEqual(
            result["status"],
            "Certificate Verification Failed"
        )

        self.assertEqual(result["severity"], "High")

    @patch("backend.scanner.ssl_scanner.connect_to_approved_ip")
    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_socket_closed_after_success(
        self,
        mock_resolve,
        mock_connect
    ):

        certificate = self.create_certificate()

        secure_socket = self.mock_successful_connection(certificate)

        mock_resolve.return_value = ["127.0.0.1"]
        mock_connect.return_value = secure_socket

        scan_ssl("https://localhost")

        secure_socket.close.assert_called_once()

    @patch("backend.scanner.ssl_scanner.resolve_approved_addresses")
    def test_no_approved_addresses(self, mock_resolve):

        mock_resolve.return_value = []

        result = scan_ssl("https://localhost")

        self.assertEqual(result["status"], "Connection Failed")


if __name__ == "__main__":
    unittest.main()
