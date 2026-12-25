import unittest

from backend.scanner.url_validator import validate_url


class URLValidatorTests(unittest.TestCase):

    def test_valid_localhost_http(self):
        self.assertTrue(validate_url("http://localhost:5000")[0])

    def test_valid_localhost_https(self):
        self.assertTrue(validate_url("https://localhost:443")[0])

    def test_valid_loopback_ip(self):
        self.assertTrue(validate_url("http://127.0.0.1:5000")[0])

    def test_valid_ipv6_loopback(self):
        self.assertTrue(validate_url("http://[::1]:5000")[0])

    def test_empty_url(self):
        self.assertFalse(validate_url("")[0])

    def test_non_string_url(self):
        self.assertFalse(validate_url(None)[0])

    def test_unsupported_protocol(self):
        self.assertFalse(validate_url("ftp://localhost")[0])

    def test_external_domain_blocked(self):
        self.assertFalse(validate_url("https://example.com")[0])

    def test_external_ip_blocked(self):
        self.assertFalse(validate_url("http://8.8.8.8")[0])

    def test_credentials_blocked(self):
        self.assertFalse(
            validate_url("http://user:password@localhost:5000")[0]
        )

    def test_disallowed_port(self):
        self.assertFalse(validate_url("http://localhost:8080")[0])

    def test_invalid_port_format(self):
        self.assertFalse(validate_url("http://localhost:abc")[0])

    def test_fragment_blocked(self):
        self.assertFalse(
            validate_url("http://localhost:5000/#section")[0]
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


if __name__ == "__main__":
    unittest.main()
