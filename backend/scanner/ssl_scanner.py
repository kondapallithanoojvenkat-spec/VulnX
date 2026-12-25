import ssl
import socket
import certifi
import ipaddress

from datetime import datetime, timezone
from urllib.parse import urlparse

from backend.scanner.safe_connection import (
    resolve_approved_addresses,
    SafeConnectionError
)


TIMEOUT = 10

LOCAL_HOSTNAMES = {
    "localhost",
    "127.0.0.1",
    "::1",
}


def _is_public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False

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


def connect_to_approved_ip(hostname, port, approved_ip):

    address = ipaddress.ip_address(approved_ip)

    is_local = hostname.lower() in LOCAL_HOSTNAMES

    if is_local:
        if not address.is_loopback:
            raise SafeConnectionError(
                "Non-loopback IP address blocked."
            )
    else:
        if not _is_public_ip(approved_ip):
            raise SafeConnectionError(
                "Private or restricted IP address blocked."
            )

    family = (
        socket.AF_INET6
        if address.version == 6
        else socket.AF_INET
    )

    connection = socket.socket(
        family,
        socket.SOCK_STREAM
    )

    connection.settimeout(TIMEOUT)

    try:

        if address.version == 6:
            connection.connect(
                (str(address), port, 0, 0)
            )
        else:
            connection.connect(
                (str(address), port)
            )

        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        secure_socket = context.wrap_socket(
            connection,
            server_hostname=hostname
        )

        return secure_socket

    except Exception:
        connection.close()
        raise


def scan_ssl(url):

    hostname = None

    try:

        if not isinstance(url, str) or not url.strip():
            raise ValueError("Invalid URL.")

        if any(
            ord(char) < 32 or ord(char) == 127
            for char in url
        ):
            raise ValueError("Control characters are not allowed.")

        parsed = urlparse(url.strip())

        if parsed.scheme.lower() != "https":
            return {
                "status": "Not HTTPS",
                "message": "Target does not use HTTPS.",
                "severity": "Medium",
                "recommendation": "Configure HTTPS for the website."
            }

        if not parsed.netloc or not parsed.hostname:
            return {
                "status": "Invalid URL",
                "severity": "Medium",
                "error": "Hostname is missing."
            }

        hostname = parsed.hostname.lower()

        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL credentials are not allowed.")

        if parsed.fragment:
            raise ValueError("URL fragments are not allowed.")

        if "%" in hostname:
            raise ValueError("IPv6 zone identifiers are not allowed.")

        port = parsed.port if parsed.port is not None else 443

        if hostname in LOCAL_HOSTNAMES:
            if port not in {443, 5000}:
                raise ValueError("Local port is not allowed.")
        elif port != 443:
            raise ValueError("Public HTTPS is restricted to port 443.")

        addresses = resolve_approved_addresses(
            hostname,
            port
        )

        if not addresses:
            raise SafeConnectionError(
                "No approved IP addresses were returned."
            )

        current_time = datetime.now(timezone.utc)

        secure_socket = None
        last_error = None

        for approved_ip in addresses:

            try:

                secure_socket = connect_to_approved_ip(
                    hostname,
                    port,
                    approved_ip
                )

                break

            except ssl.SSLCertVerificationError as error:

                return {
                    "hostname": hostname,
                    "port": port,
                    "status": "Certificate Verification Failed",
                    "severity": "High",
                    "verification_error": str(error)
                }

            except (ssl.SSLError, OSError, SafeConnectionError) as error:

                last_error = error

        if secure_socket is None:

            raise SafeConnectionError(
                "Unable to establish a secure TLS connection."
            ) from last_error

        try:

            certificate = secure_socket.getpeercert()
            tls_version = secure_socket.version()

            cipher = secure_socket.cipher()
            cipher_name = cipher[0] if cipher else None

        finally:

            secure_socket.close()

        if not certificate:

            return {
                "hostname": hostname,
                "port": port,
                "status": "Certificate Information Unavailable",
                "severity": "Medium"
            }

        not_before = datetime.strptime(
            certificate["notBefore"],
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        not_after = datetime.strptime(
            certificate["notAfter"],
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        days_remaining = (
            not_after - current_time
        ).days

        issuer = certificate.get("issuer", [])
        subject = certificate.get("subject", [])

        issuer_name = ", ".join(
            value
            for group in issuer
            for key, value in group
            if key == "commonName"
        )

        subject_name = ", ".join(
            value
            for group in subject
            for key, value in group
            if key == "commonName"
        )

        if days_remaining < 0:
            status = "Expired"
            severity = "High"

        elif days_remaining <= 30:
            status = "Expiring Soon"
            severity = "Medium"

        else:
            status = "Valid"
            severity = "Informational"

        return {
            "hostname": hostname,
            "port": port,
            "status": status,
            "severity": severity,
            "issuer": issuer_name,
            "subject": subject_name,
            "valid_from": not_before.isoformat(),
            "valid_until": not_after.isoformat(),
            "days_remaining": days_remaining,
            "tls_version": tls_version,
            "cipher": cipher_name,
            "verification_error": None
        }

    except (
        ssl.SSLError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        SafeConnectionError
    ) as error:

        return {
            "hostname": hostname,
            "status": "Connection Failed",
            "severity": "Medium",
            "error": str(error)
        }