import http.client
import ipaddress
import math
import re
import socket
import ssl

from http.cookies import SimpleCookie
from types import SimpleNamespace
from urllib.parse import urlparse

import certifi

from backend.scanner.url_validator import validate_url


TIMEOUT = 5
MAX_TIMEOUT = 15
MAX_RESPONSE_BYTES = 1024 * 1024

NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")

LOCAL_HOSTNAMES = {
    "localhost",
    "127.0.0.1",
    "::1",
}

LOCAL_ALLOWED_PORTS = {
    80,
    443,
    5000,
}


class SafeConnectionError(Exception):
    """Raised when a safe connection cannot be established."""


def _is_public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False

    if isinstance(address, ipaddress.IPv6Address):

        # Reject IPv4-mapped IPv6 addresses.
        if address.ipv4_mapped is not None:
            return False

        # Validate IPv4 addresses embedded in the well-known NAT64 prefix.
        if address in NAT64_PREFIX:
            embedded_ipv4 = ipaddress.IPv4Address(address.packed[-4:])
            return _is_public_ip(str(embedded_ipv4))

    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


class SafeHTTPResponse:

    def __init__(self, response, connection):
        self._response = response
        self._connection = connection

        self.status_code = response.status
        self.headers = response.headers
        self.encoding = "utf-8"

        content_type = self.headers.get("Content-Type", "")

        for item in content_type.split(";"):
            item = item.strip()

            if item.lower().startswith("charset="):
                self.encoding = item.split("=", 1)[1].strip()
                break

        self.cookies = self._parse_cookies()
        self._closed = False
        self._bytes_read = 0

    def _parse_cookies(self):
        cookies = []

        for header in self.headers.get_all("Set-Cookie", []):
            parsed = SimpleCookie()

            try:
                parsed.load(header)
            except Exception:
                continue

            for name, morsel in parsed.items():
                rest = {}

                if morsel["httponly"]:
                    rest["HttpOnly"] = True

                if morsel["samesite"]:
                    rest["SameSite"] = morsel["samesite"]

                cookies.append(
                    SimpleNamespace(
                        name=name,
                        value=morsel.value,
                        secure=bool(morsel["secure"]),
                        expires=morsel["expires"] or None,
                        _rest=rest,
                    )
                )

        return cookies

    def iter_content(self, chunk_size=8192):
        if (
            not isinstance(chunk_size, int)
            or isinstance(chunk_size, bool)
            or chunk_size <= 0
        ):
            raise ValueError("Chunk size must be a positive integer.")

        while True:
            remaining = MAX_RESPONSE_BYTES - self._bytes_read

            if remaining <= 0:
                extra = self._response.read(1)

                if extra:
                    raise SafeConnectionError(
                        "Response exceeded the maximum allowed size."
                    )

                break

            chunk = self._response.read(
                min(chunk_size, remaining)
            )

            if not chunk:
                break

            self._bytes_read += len(chunk)
            yield chunk

    def close(self):
        if self._closed:
            return

        self._closed = True

        try:
            self._response.close()
        finally:
            self._connection.close()


class PinnedHTTPConnection(http.client.HTTPConnection):

    def __init__(self, hostname, port, approved_ip, timeout):
        super().__init__(
            host=hostname,
            port=port,
            timeout=timeout,
        )

        self.approved_ip = approved_ip

    def connect(self):
        address = ipaddress.ip_address(self.approved_ip)

        family = (
            socket.AF_INET6
            if address.version == 6
            else socket.AF_INET
        )

        connection = socket.socket(
            family,
            socket.SOCK_STREAM,
        )

        connection.settimeout(self.timeout)

        try:
            if family == socket.AF_INET6:
                socket_address = (
                    self.approved_ip,
                    self.port,
                    0,
                    0,
                )
            else:
                socket_address = (
                    self.approved_ip,
                    self.port,
                )

            connection.connect(socket_address)

        except Exception:
            connection.close()
            raise

        self.sock = connection


class PinnedHTTPSConnection(PinnedHTTPConnection):

    def __init__(
        self,
        hostname,
        port,
        approved_ip,
        timeout,
    ):
        super().__init__(
            hostname,
            port,
            approved_ip,
            timeout,
        )

        self.context = ssl.create_default_context(
            cafile=certifi.where()
        )

    def connect(self):
        super().connect()

        try:
            self.sock = self.context.wrap_socket(
                self.sock,
                server_hostname=self.host,
            )

        except Exception:
            self.close()
            raise


def resolve_approved_addresses(hostname, port):

    hostname = hostname.lower()

    is_local = hostname in LOCAL_HOSTNAMES

    try:
        results = socket.getaddrinfo(
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )

    except socket.gaierror as error:
        raise SafeConnectionError(
            "Hostname resolution failed."
        ) from error

    if not results:
        raise SafeConnectionError(
            "Hostname resolution returned no addresses."
        )

    approved_addresses = []

    for result in results:
        resolved_ip = result[4][0]

        if "%" in resolved_ip:
            raise SafeConnectionError(
                "IPv6 zone identifiers are not allowed."
            )

        try:
            address = ipaddress.ip_address(resolved_ip)

        except ValueError as error:
            raise SafeConnectionError(
                "Invalid resolved IP address."
            ) from error

        if isinstance(address, ipaddress.IPv6Address):

            if address.ipv4_mapped is not None:
                raise SafeConnectionError(
                    "IPv4-mapped IPv6 addresses are blocked."
                )

            # Convert well-known NAT64 addresses into their embedded IPv4.
            # The embedded IPv4 is validated and the connection is pinned
            # directly to that IPv4 address.
            if address in NAT64_PREFIX:
                embedded_ipv4 = ipaddress.IPv4Address(
                    address.packed[-4:]
                )

                if not _is_public_ip(str(embedded_ipv4)):
                    raise SafeConnectionError(
                        "Private or restricted NAT64 destination blocked."
                    )

                address = embedded_ipv4

        if is_local:
            if not address.is_loopback:
                raise SafeConnectionError(
                    "Non-loopback addresses are blocked."
                )

        else:
            if not _is_public_ip(str(address)):
                raise SafeConnectionError(
                    "Private or restricted network addresses are blocked."
                )

        approved_addresses.append(str(address))

    return list(dict.fromkeys(approved_addresses))


def safe_get(url, timeout=TIMEOUT, headers=None):

    valid, message = validate_url(url)

    if not valid:
        raise SafeConnectionError(message)

    if (
        not isinstance(timeout, (int, float))
        or isinstance(timeout, bool)
        or not math.isfinite(timeout)
        or timeout <= 0
        or timeout > MAX_TIMEOUT
    ):
        raise SafeConnectionError("Invalid timeout value.")

    try:
        parsed = urlparse(url.strip())

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname.lower()

        port = parsed.port

    except (ValueError, AttributeError) as error:
        raise SafeConnectionError(
            "Malformed target URL."
        ) from error

    if port is None:
        port = 443 if scheme == "https" else 80

    if hostname in LOCAL_HOSTNAMES:
        if port not in LOCAL_ALLOWED_PORTS:
            raise SafeConnectionError("Port is not allowed.")

    else:
        expected_port = 443 if scheme == "https" else 80

        if port != expected_port:
            raise SafeConnectionError(
                "Public websites are restricted to ports 80 and 443."
            )

    approved_addresses = resolve_approved_addresses(
        hostname,
        port,
    )

    request_headers = {
        "User-Agent": "VulnX-Security-Scanner/1.0",
        "Connection": "close",
    }

    if headers is not None:

        if not isinstance(headers, dict):
            raise SafeConnectionError(
                "Invalid request headers."
            )

        for name, value in headers.items():

            if not isinstance(name, str) or not isinstance(value, str):
                raise SafeConnectionError(
                    "Invalid request header."
                )

            if not re.fullmatch(
                r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+",
                name,
            ):
                raise SafeConnectionError(
                    "Invalid request header name."
                )

            if (
                len(name) > 256
                or len(value) > 8192
                or any(
                    (ord(char) < 32 and char != "\t")
                    or ord(char) == 127
                    or ord(char) > 255
                    for char in value
                )
            ):
                raise SafeConnectionError(
                    "Invalid request header value."
                )

            if name.lower() in {
                "host",
                "connection",
                "transfer-encoding",
            }:
                raise SafeConnectionError(
                    "Restricted request header."
                )

            request_headers[name] = value

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    if ":" in hostname:
        host_header = f"[{hostname}]"
    else:
        host_header = hostname

    default_port = 443 if scheme == "https" else 80

    if port != default_port:
        host_header = f"{host_header}:{port}"

    request_headers["Host"] = host_header

    last_error = None

    for approved_ip in approved_addresses:
        connection = None

        try:
            if scheme == "https":
                connection = PinnedHTTPSConnection(
                    hostname,
                    port,
                    approved_ip,
                    timeout,
                )
            else:
                connection = PinnedHTTPConnection(
                    hostname,
                    port,
                    approved_ip,
                    timeout,
                )

            connection.request(
                "GET",
                path,
                headers=request_headers,
            )

            response = connection.getresponse()

            # Redirects are returned to the caller but never followed
            # automatically. Each new target must be validated separately.
            return SafeHTTPResponse(
                response,
                connection,
            )

        except (
            OSError,
            ssl.SSLError,
            http.client.HTTPException,
        ) as error:

            last_error = error

            if connection is not None:
                connection.close()

    raise SafeConnectionError(
        "Unable to connect to an approved website address."
    ) from last_error