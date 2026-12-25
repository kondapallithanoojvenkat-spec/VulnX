import ipaddress
import re
from urllib.parse import urlparse


ALLOWED_SCHEMES = {"http", "https"}

LOCAL_HOSTNAMES = {
    "localhost",
    "127.0.0.1",
    "::1",
}

LOCAL_ALLOWED_PORTS = {80, 443, 5000}

BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".test",
    ".invalid",
    ".example",
    ".onion",
)


def _is_public_ip(hostname):
    try:
        address = ipaddress.ip_address(hostname)

    except ValueError:
        return None

    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return False

    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def _valid_public_hostname(hostname):
    if not hostname or len(hostname) > 253:
        return False

    if hostname.endswith("."):
        hostname = hostname[:-1]

    if not hostname or "." not in hostname:
        return False

    if hostname in LOCAL_HOSTNAMES:
        return False

    if any(hostname.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        return False

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    labels = hostname.split(".")

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
                label,
            )
        ):
            return False

    return True


def validate_url(url):

    if not isinstance(url, str):
        return False, "Invalid URL format."

    if not url:
        return False, "URL cannot be empty."

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return False, "Control characters are not allowed."

    url = url.strip()

    if not url:
        return False, "URL cannot be empty."

    if "\\" in url or any(char.isspace() for char in url):
        return False, "Invalid characters in URL."

    try:
        parsed = urlparse(url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        if scheme not in ALLOWED_SCHEMES:
            return False, "Only HTTP and HTTPS URLs are allowed."

        if not parsed.netloc or not hostname:
            return False, "Invalid hostname."

        if parsed.username is not None or parsed.password is not None:
            return False, "URLs containing credentials are not allowed."

        if parsed.fragment:
            return False, "URL fragments are not allowed."

        hostname = hostname.lower()

        if "%" in hostname:
            return False, "IPv6 zone identifiers are not allowed."

        port = parsed.port

        if port is None:
            port = 443 if scheme == "https" else 80

        if hostname in LOCAL_HOSTNAMES:
            if port not in LOCAL_ALLOWED_PORTS:
                return False, "Port is not allowed."

            if hostname in {"127.0.0.1", "::1"}:
                address = ipaddress.ip_address(hostname)

                if not address.is_loopback:
                    return False, "Invalid local address."

            return True, "URL validated successfully."

        public_ip = _is_public_ip(hostname)

        if public_ip is False:
            return False, "Private or restricted IP addresses are blocked."

        if public_ip is None:
            if not _valid_public_hostname(hostname):
                return False, "Invalid or restricted hostname."

        expected_port = 443 if scheme == "https" else 80

        if port != expected_port:
            return False, "Public websites are restricted to ports 80 and 443."

        return True, "URL validated successfully."

    except (ValueError, UnicodeError):
        return False, "Invalid URL."