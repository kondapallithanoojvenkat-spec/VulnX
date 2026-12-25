import ipaddress
from urllib.parse import urlparse


ALLOWED_SCHEMES = {"http", "https"}

ALLOWED_HOSTNAMES = {
    "localhost",
    "127.0.0.1",
    "::1",
}

ALLOWED_PORTS = {80, 443, 5000}


def validate_url(url):

    if not isinstance(url, str):
        return False, "Invalid URL format."

    if not url:
        return False, "URL cannot be empty."

    # Check the original string before urlparse can normalize it.
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return False, "Control characters are not allowed."

    url = url.strip()

    if not url:
        return False, "URL cannot be empty."

    try:
        parsed = urlparse(url)

        scheme = parsed.scheme.lower()

        if scheme not in ALLOWED_SCHEMES:
            return False, "Only HTTP and HTTPS URLs are allowed."

        if not parsed.netloc or not parsed.hostname:
            return False, "Invalid hostname."

        if parsed.username is not None or parsed.password is not None:
            return False, "URLs containing credentials are not allowed."

        if parsed.fragment:
            return False, "URL fragments are not allowed."

        hostname = parsed.hostname.lower()

        if "%" in hostname:
            return False, "IPv6 zone identifiers are not allowed."

        if hostname not in ALLOWED_HOSTNAMES:
            return False, "Only localhost targets are allowed."

        port = parsed.port

        if port is None:
            port = 443 if scheme == "https" else 80

        if port not in ALLOWED_PORTS:
            return False, "Port is not allowed."

        try:
            address = ipaddress.ip_address(hostname)

            if isinstance(address, ipaddress.IPv6Address):
                if address.ipv4_mapped is not None:
                    return False, "IPv4-mapped IPv6 addresses are blocked."

            if not address.is_loopback:
                return False, "Non-loopback addresses are blocked."

        except ValueError:
            if hostname != "localhost":
                return False, "Invalid hostname."

        return True, "URL validated successfully."

    except (ValueError, UnicodeError):
        return False, "Invalid URL."