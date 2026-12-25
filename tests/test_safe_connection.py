
import unittest
import socket

from unittest.mock import patch

from backend.scanner.safe_connection import (
    safe_get,
    resolve_approved_addresses,
    SafeConnectionError,
    PinnedHTTPConnection
)


class SafeConnectionTests(unittest.TestCase):

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_localhost_resolution(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 80)
            )
        ]

        result = resolve_approved_addresses("localhost", 80)
        self.assertEqual(result, ["127.0.0.1"])

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_external_ip_blocked(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", 80)
            )
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("localhost", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_mixed_dns_addresses_blocked(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 80)
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("8.8.8.8", 80)
            )
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("localhost", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_empty_dns_response(self, mock_dns):
        mock_dns.return_value = []

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("localhost", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_dns_failure(self, mock_dns):
        mock_dns.side_effect = socket.gaierror

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("localhost", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_external_hostname_blocked(self, mock_dns):
        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

        mock_dns.assert_not_called()

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_ipv4_mapped_ipv6_blocked(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                6,
                "",
                ("::ffff:127.0.0.1", 80, 0, 0)
            )
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("localhost", 80)

    def test_invalid_url_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("")

    def test_external_target_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("https://example.com")

    def test_unsupported_protocol_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("ftp://localhost")

    def test_credentials_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://admin:password@localhost")

    def test_fragment_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://localhost/#test")

    def test_disallowed_port_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://localhost:8080")

    def test_invalid_port_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://localhost:invalid")

    def test_ipv6_zone_identifier_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://[::1%25eth0]")

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    @patch("backend.scanner.safe_connection.socket.socket")
    def test_connection_uses_approved_ip(self, mock_socket, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 80)
            )
        ]

        connection = PinnedHTTPConnection(
            "localhost",
            80,
            "127.0.0.1",
            5
        )

        connection.connect()

        mock_socket.return_value.connect.assert_called_once_with(
            ("127.0.0.1", 80)
        )

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    @patch("backend.scanner.safe_connection.socket.socket")
    def test_pinned_connection_does_not_resolve_hostname(
        self,
        mock_socket,
        mock_dns
    ):
        connection = PinnedHTTPConnection(
            "localhost",
            80,
            "127.0.0.1",
            5
        )

        connection.connect()
        mock_dns.assert_not_called()

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_only_one_dns_resolution_per_safe_get(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("127.0.0.1", 80)
            )
        ]

        with patch(
            "backend.scanner.safe_connection.PinnedHTTPConnection.request",
            side_effect=OSError("Test connection stopped")
        ):
            with self.assertRaises(SafeConnectionError):
                safe_get("http://localhost")

        mock_dns.assert_called_once()

    # Request header security tests

    def test_header_carriage_return_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\rInjected: true"}
            )

    def test_header_newline_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\nInjected: true"}
            )

    def test_header_name_carriage_return_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test\rInjected": "value"}
            )

    def test_header_name_newline_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test\nInjected": "value"}
            )

    def test_custom_host_header_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"Host": "example.com"}
            )

    def test_non_string_header_name_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={123: "value"}
            )

    def test_non_string_header_value_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": 123}
            )

    def test_header_name_with_space_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X Test": "value"}
            )

    def test_header_name_with_colon_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test:Injected": "value"}
            )

    def test_header_value_control_character_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\x01"}
            )

    def test_header_value_delete_character_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\x7f"}
            )



if __name__ == "__main__":
    unittest.main()
