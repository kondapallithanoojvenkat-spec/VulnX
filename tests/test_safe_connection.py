import io
import socket
import unittest

from email.message import Message
from unittest.mock import Mock, patch

from backend.scanner.safe_connection import (
    safe_get,
    resolve_approved_addresses,
    SafeConnectionError,
    PinnedHTTPConnection,
    SafeHTTPResponse,
    MAX_RESPONSE_BYTES,
)


def dns_result(ip, family=None):
    if family is None:
        family = (
            socket.AF_INET6
            if ":" in ip
            else socket.AF_INET
        )

    address = (
        (ip, 80, 0, 0)
        if family == socket.AF_INET6
        else (ip, 80)
    )

    return (
        family,
        socket.SOCK_STREAM,
        6,
        "",
        address,
    )


class FakeHTTPResponse:
    def __init__(self, body=b""):
        self.status = 200
        self.headers = Message()
        self.headers["Content-Type"] = "text/plain"
        self.stream = io.BytesIO(body)

    def read(self, size=-1):
        return self.stream.read(size)

    def close(self):
        self.stream.close()


class SafeConnectionTests(unittest.TestCase):

    # DNS resolution tests

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_localhost_resolution(self, mock_dns):
        mock_dns.return_value = [
            dns_result("127.0.0.1")
        ]

        result = resolve_approved_addresses("localhost", 80)

        self.assertEqual(result, ["127.0.0.1"])

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_public_hostname_resolution(self, mock_dns):
        mock_dns.return_value = [
            dns_result("8.8.8.8")
        ]

        result = resolve_approved_addresses("example.com", 443)

        self.assertEqual(result, ["8.8.8.8"])

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_private_ip_blocked(self, mock_dns):
        mock_dns.return_value = [
            dns_result("192.168.1.10")
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_loopback_ip_blocked_for_public_hostname(self, mock_dns):
        mock_dns.return_value = [
            dns_result("127.0.0.1")
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_link_local_ip_blocked(self, mock_dns):
        mock_dns.return_value = [
            dns_result("169.254.169.254")
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_mixed_dns_addresses_blocked(self, mock_dns):
        mock_dns.return_value = [
            dns_result("8.8.8.8"),
            dns_result("192.168.1.10"),
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_empty_dns_response(self, mock_dns):
        mock_dns.return_value = []

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_dns_failure(self, mock_dns):
        mock_dns.side_effect = socket.gaierror

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_ipv4_mapped_ipv6_blocked(self, mock_dns):
        mock_dns.return_value = [
            dns_result(
                "::ffff:8.8.8.8",
                socket.AF_INET6,
            )
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 80)

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_duplicate_dns_addresses_removed(self, mock_dns):
        mock_dns.return_value = [
            dns_result("8.8.8.8"),
            dns_result("8.8.8.8"),
        ]

        result = resolve_approved_addresses("example.com", 80)

        self.assertEqual(result, ["8.8.8.8"])

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_public_nat64_address_converted_to_ipv4(self, mock_dns):
        mock_dns.return_value = [
            dns_result(
                "64:ff9b::808:808",
                socket.AF_INET6,
            )
        ]

        result = resolve_approved_addresses("example.com", 443)

        self.assertEqual(result, ["8.8.8.8"])

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_private_nat64_address_blocked(self, mock_dns):
        mock_dns.return_value = [
            dns_result(
                "64:ff9b::a00:1",
                socket.AF_INET6,
            )
        ]

        with self.assertRaises(SafeConnectionError):
            resolve_approved_addresses("example.com", 443)

    # URL and connection validation

    def test_invalid_url_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("")

    def test_unsupported_protocol_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("ftp://example.com")

    def test_credentials_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://admin:password@example.com")

    def test_fragment_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://example.com/#test")

    def test_disallowed_port_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://example.com:8080")

    def test_invalid_port_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://example.com:invalid")

    def test_ipv6_zone_identifier_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("http://[fe80::1%25eth0]")

    def test_invalid_timeout_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("https://example.com", timeout=0)

    def test_excessive_timeout_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("https://example.com", timeout=100)

    def test_boolean_timeout_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get("https://example.com", timeout=True)

    # IP pinning tests

    @patch("backend.scanner.safe_connection.socket.socket")
    def test_connection_uses_approved_ip(self, mock_socket):
        connection = PinnedHTTPConnection(
            "example.com",
            80,
            "8.8.8.8",
            5,
        )

        connection.connect()

        mock_socket.return_value.connect.assert_called_once_with(
            ("8.8.8.8", 80)
        )

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    @patch("backend.scanner.safe_connection.socket.socket")
    def test_pinned_connection_does_not_resolve_hostname(
        self,
        mock_socket,
        mock_dns,
    ):
        connection = PinnedHTTPConnection(
            "example.com",
            80,
            "8.8.8.8",
            5,
        )

        connection.connect()

        mock_dns.assert_not_called()

    @patch("backend.scanner.safe_connection.socket.getaddrinfo")
    def test_only_one_dns_resolution_per_safe_get(self, mock_dns):
        mock_dns.return_value = [
            dns_result("8.8.8.8")
        ]

        with patch(
            "backend.scanner.safe_connection.PinnedHTTPConnection.request",
            side_effect=OSError("Test connection stopped"),
        ):
            with self.assertRaises(SafeConnectionError):
                safe_get("http://example.com")

        mock_dns.assert_called_once()

    # Request header security tests

    def test_header_carriage_return_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\rInjected: true"},
            )

    def test_header_newline_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\nInjected: true"},
            )

    def test_header_name_carriage_return_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test\rInjected": "value"},
            )

    def test_header_name_newline_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test\nInjected": "value"},
            )

    def test_custom_host_header_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"Host": "example.com"},
            )

    def test_non_string_header_name_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={123: "value"},
            )

    def test_non_string_header_value_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": 123},
            )

    def test_header_name_with_space_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X Test": "value"},
            )

    def test_header_name_with_colon_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test:Injected": "value"},
            )

    def test_header_value_control_character_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\x01"},
            )

    def test_header_value_delete_character_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers={"X-Test": "value\x7f"},
            )

    def test_non_dictionary_headers_blocked(self):
        with self.assertRaises(SafeConnectionError):
            safe_get(
                "http://localhost",
                headers=["invalid"],
            )

    # Response size and streaming tests

    def create_response(self, body):
        raw_response = FakeHTTPResponse(body)
        connection = Mock()

        return SafeHTTPResponse(raw_response, connection)

    def test_response_exactly_at_size_limit_allowed(self):
        body = b"x" * MAX_RESPONSE_BYTES
        response = self.create_response(body)

        try:
            chunks = list(response.iter_content(chunk_size=8192))

            self.assertEqual(
                sum(len(chunk) for chunk in chunks),
                MAX_RESPONSE_BYTES,
            )
        finally:
            response.close()

    def test_response_over_size_limit_blocked(self):
        body = b"x" * (MAX_RESPONSE_BYTES + 1)
        response = self.create_response(body)

        try:
            with self.assertRaises(SafeConnectionError):
                list(response.iter_content(chunk_size=8192))
        finally:
            response.close()

    def test_zero_chunk_size_blocked(self):
        response = self.create_response(b"test")

        try:
            with self.assertRaises(ValueError):
                list(response.iter_content(chunk_size=0))
        finally:
            response.close()

    def test_negative_chunk_size_blocked(self):
        response = self.create_response(b"test")

        try:
            with self.assertRaises(ValueError):
                list(response.iter_content(chunk_size=-1))
        finally:
            response.close()

    def test_float_chunk_size_blocked(self):
        response = self.create_response(b"test")

        try:
            with self.assertRaises(ValueError):
                list(response.iter_content(chunk_size=1.5))
        finally:
            response.close()

    def test_boolean_chunk_size_blocked(self):
        response = self.create_response(b"test")

        try:
            with self.assertRaises(ValueError):
                list(response.iter_content(chunk_size=True))
        finally:
            response.close()


if __name__ == "__main__":
    unittest.main()