import http.client
import ipaddress
import math
import socket
import ssl
import re
from http.cookies import SimpleCookie
from types import SimpleNamespace
from urllib.parse import urlparse

import certifi


TIMEOUT = 5

ALLOWED_HOSTNAMES = {
    "localhost",
    "127.0.0.1",
    "::1",
}

ALLOWED_PORTS = {
    80,
    443,
    5000,
}


class SafeConnectionError(Exception):
    """Raised when a safe local connection cannot be established."""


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

    def _parse_cookies(self):
        cookies = []

        for header in self.headers.get_all("Set-Cookie", []):
            parsed = SimpleCookie()

            try:
                parsed.load(header)
            except Exception:
                continue

            for name, morsel in parsed.items():
                expires = morsel["expires"] or None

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
                        expires=expires,
                        _rest=rest,
                    )
                )

        return cookies

    def iter_content(self, chunk_size=8192):
        if chunk_size <= 0:
            raise ValueError("Chunk size must be positive.")

        while True:
            chunk = self._response.read(chunk_size)

            if not chunk:
                break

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

            # Connect directly to the approved IP.
            # Never resolve the hostname again here.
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
            # Preserve hostname verification and SNI.
            self.sock = self.context.wrap_socket(
                self.sock,
                server_hostname=self.host,
            )

        except Exception:
            self.close()
            raise


def resolve_approved_addresses(hostname, port):
    hostname = hostname.lower()

    if hostname not in ALLOWED_HOSTNAMES:
        raise SafeConnectionError(
            "Only localhost targets are allowed."
        )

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

        # Reject scoped IPv6 addresses.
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

        if not address.is_loopback:
            raise SafeConnectionError(
                "Non-loopback addresses are blocked."
            )

        approved_addresses.append(str(address))

    return list(dict.fromkeys(approved_addresses))


def safe_get(url, timeout=TIMEOUT, headers=None):

    if not isinstance(url, str) or not url.strip():
        raise SafeConnectionError("Invalid target URL.")

    url = url.strip()

    if any(ord(character) < 32 or ord(character) == 127 for character in url):
        raise SafeConnectionError(
            "Control characters are not allowed in URLs."
        )

    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
        raise SafeConnectionError("Invalid timeout value.")

    if not math.isfinite(timeout) or timeout <= 0:
        raise SafeConnectionError("Invalid timeout value.")

    try:
        parsed = urlparse(url)

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname

        if parsed.fragment:
            raise SafeConnectionError(
                "URL fragments are not allowed."
            )

        if parsed.username is not None or parsed.password is not None:
            raise SafeConnectionError(
                "URL credentials are not allowed."
            )

        port = parsed.port

    except ValueError as error:
        raise SafeConnectionError(
            "Malformed target URL."
        ) from error

    if scheme not in {"http", "https"}:
        raise SafeConnectionError(
            "Only HTTP and HTTPS URLs are supported."
        )

    if not hostname:
        raise SafeConnectionError(
            "Invalid target hostname."
        )

    hostname = hostname.lower()

    if "%" in hostname:
        raise SafeConnectionError(
            "IPv6 zone identifiers are not allowed."
        )

    if hostname not in ALLOWED_HOSTNAMES:
        raise SafeConnectionError(
            "Only localhost targets are allowed."
        )

    if port is None:
        port = 443 if scheme == "https" else 80

    if port not in ALLOWED_PORTS:
        raise SafeConnectionError(
            "Port is not allowed."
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

            # Validate HTTP header names using RFC token characters.
            if not re.fullmatch(
                r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+",
                name
            ):
                raise SafeConnectionError(
                    "Invalid request header name."
                )

            # Reject prohibited control characters in header values.
            if any(
                (ord(char) < 32 and char != "\t")
                or ord(char) == 127
                or ord(char) > 255
                for char in value
            ):
                raise SafeConnectionError(
                    "Invalid request header value."
                )

            if name.lower() == "host":
                raise SafeConnectionError(
                    "Custom Host headers are not allowed."
                )

            request_headers[name] = value

        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise SafeConnectionError(
                    "Invalid request header."
                )

            if not name or "\r" in name or "\n" in name:
                raise SafeConnectionError(
                    "Invalid request header name."
                )

            if "\r" in value or "\n" in value:
                raise SafeConnectionError(
                    "Invalid request header value."
                )

            if name.lower() == "host":
                raise SafeConnectionError(
                    "Custom Host headers are not allowed."
                )

            request_headers[name] = value

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    if ":" in hostname:
        host_header = f"[{hostname}]"
    else:
        host_header = hostname

    if port not in {80, 443}:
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
        "Unable to connect to an approved localhost address."
    ) from last_error