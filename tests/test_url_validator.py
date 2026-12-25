import unittest

from backend.scanner.url_validator import validate_url


class URLValidatorTests(unittest.TestCase):

    # Localhost tests

    def test_valid_localhost_http(self):
        self.assertTrue(validate_url("http://localhost:5000")[0])

    def test_valid_localhost_https(self):
        self.assertTrue(validate_url("https://localhost:443")[0])

    def test_valid_loopback_ip(self):
        self.assertTrue(validate_url("http://127.0.0.1:5000")[0])

    def test_valid_ipv6_loopback(self):
        self.assertTrue(validate_url("http://[::1]:5000")[0])

    # Public website tests

    def test_valid_public_http_domain(self):
        self.assertTrue(validate_url("http://example.com")[0])

    def test_valid_public_https_domain(self):
        self.assertTrue(validate_url("https://example.com")[0])

    def test_valid_public_ip(self):
        self.assertTrue(validate_url("https://8.8.8.8")[0])

    def test_public_http_port_80(self):
        self.assertTrue(validate_url("http://example.com:80")[0])

    def test_public_https_port_443(self):
        self.assertTrue(validate_url("https://example.com:443")[0])

    # Invalid URL tests

    def test_empty_url(self):
        self.assertFalse(validate_url("")[0])

    def test_non_string_url(self):
        self.assertFalse(validate_url(None)[0])

    def test_unsupported_protocol(self):
        self.assertFalse(validate_url("ftp://example.com")[0])

    def test_credentials_blocked(self):
        self.assertFalse(
            validate_url("http://user:password@example.com")[0]
        )

    def test_disallowed_local_port(self):
        self.assertFalse(validate_url("http://localhost:8080")[0])

    def test_disallowed_public_port(self):
        self.assertFalse(validate_url("https://example.com:8080")[0])

    def test_invalid_port_format(self):
        self.assertFalse(validate_url("http://localhost:abc")[0])

    def test_fragment_blocked(self):
        self.assertFalse(
            validate_url("https://example.com/#section")[0]
        )

    def test_ipv6_zone_identifier_blocked(self):
        self.assertFalse(
            validate_url("http://[fe80::1%25eth0]:5000")[0]
        )

    def test_control_characters_blocked(self):
        self.assertFalse(
            validate_url("http://localhost:5000/\r\n")[0]
        )

    def test_ipv4_mapped_ipv6_blocked(self):
        self.assertFalse(
            validate_url("http://[::ffff:127.0.0.1]:5000")[0]
        )

    # Restricted IP and hostname tests

    def test_private_ipv4_blocked(self):
        self.assertFalse(validate_url("http://192.168.1.1")[0])

    def test_loopback_ip_blocked_as_public_target(self):
        self.assertFalse(validate_url("http://127.0.0.2")[0])

    def test_link_local_ip_blocked(self):
        self.assertFalse(validate_url("http://169.254.169.254")[0])

    def test_unspecified_ip_blocked(self):
        self.assertFalse(validate_url("http://0.0.0.0")[0])

    def test_multicast_ip_blocked(self):
        self.assertFalse(validate_url("http://224.0.0.1")[0])

    def test_local_hostname_suffix_blocked(self):
        self.assertFalse(validate_url("http://server.localhost")[0])

    def test_internal_hostname_blocked(self):
        self.assertFalse(validate_url("http://metadata.internal")[0])

    def test_single_label_hostname_blocked(self):
        self.assertFalse(validate_url("http://intranet")[0])

    def test_backslash_blocked(self):
        self.assertFalse(
            validate_url("https://example.com\\@127.0.0.1")[0]
        )

    def test_whitespace_blocked(self):
        self.assertFalse(
            validate_url("https://example .com")[0]
        )


if __name__ == "__main__":
    unittest.main()