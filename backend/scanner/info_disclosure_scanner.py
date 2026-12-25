import re
import ipaddress

from backend.scanner.safe_connection import safe_get, SafeConnectionError


MAX_RESPONSE_SIZE = 1024 * 1024
TIMEOUT = 5

# RFC1918 private IPv4 networks only.
PRIVATE_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def create_finding(issue, severity, evidence, recommendation):
    return {
        "issue": issue,
        "severity": severity,
        "evidence": evidence,
        "recommendation": recommendation
    }


def check_information_headers(headers):

    findings = []

    disclosure_headers = {
        "Server": (
            "Server Header Disclosure",
            "The Server header reveals server software information.",
            "Remove or minimize unnecessary server version details."
        ),
        "X-Powered-By": (
            "Technology Disclosure",
            "The X-Powered-By header may reveal application technology.",
            "Remove the X-Powered-By header if it is not required."
        ),
        "X-AspNet-Version": (
            "ASP.NET Version Disclosure",
            "The response reveals an ASP.NET version.",
            "Disable unnecessary framework version headers."
        ),
        "X-AspNetMvc-Version": (
            "ASP.NET MVC Version Disclosure",
            "The response reveals an ASP.NET MVC version.",
            "Disable unnecessary framework version headers."
        )
    }

    for header_name, details in disclosure_headers.items():

        header_value = headers.get(header_name)

        if header_value:
            issue, evidence, recommendation = details

            findings.append(
                create_finding(
                    issue=issue,
                    severity="Low",
                    evidence=f"{header_name}: {str(header_value)[:150]}",
                    recommendation=recommendation
                )
            )

    return findings


def check_debug_information(body):

    findings = []

    patterns = [
        {
            "pattern": r"Traceback \(most recent call last\)",
            "issue": "Python Stack Trace Disclosure",
            "severity": "High",
            "recommendation": (
                "Disable detailed error messages in production "
                "and log exceptions securely on the server."
            )
        },
        {
            "pattern": r"at\s+[\w.$]+\([^)]*\.java:\d+\)",
            "issue": "Java Stack Trace Disclosure",
            "severity": "High",
            "recommendation": (
                "Prevent application stack traces from being displayed."
            )
        },
        {
            "pattern": r"System\.(Web|NullReferenceException)",
            "issue": "ASP.NET Error Disclosure",
            "severity": "High",
            "recommendation": (
                "Use generic error pages instead of exposing "
                "internal application exceptions."
            )
        },
        {
            "pattern": r"Whoops! There was an error",
            "issue": "Debug Error Page Disclosure",
            "severity": "Medium",
            "recommendation": (
                "Disable development error pages in production."
            )
        },
        {
            "pattern": r"SQLSTATE\[[0-9A-Z]+\]",
            "issue": "Database Error Disclosure",
            "severity": "Medium",
            "recommendation": (
                "Hide database error details from public responses."
            )
        }
    ]

    for item in patterns:

        if re.search(item["pattern"], body, re.IGNORECASE):

            findings.append(
                create_finding(
                    issue=item["issue"],
                    severity=item["severity"],
                    evidence="A recognizable error/debug pattern was detected.",
                    recommendation=item["recommendation"]
                )
            )

    return findings


def check_internal_paths(body):

    findings = []

    path_patterns = [
        r"[A-Z]:\\(?:Users|Windows|inetpub|xampp|wamp)\\[^\s\"'<>]+",
        r"/var/www/[^\s\"'<>]+",
        r"/home/[a-zA-Z0-9_.-]+/[^\s\"'<>]+",
        r"/usr/local/[^\s\"'<>]+"
    ]

    for pattern in path_patterns:

        if re.search(pattern, body, re.IGNORECASE):

            findings.append(
                create_finding(
                    issue="Internal File Path Disclosure",
                    severity="Medium",
                    evidence="An internal filesystem path appears in the response.",
                    recommendation=(
                        "Avoid exposing server filesystem paths "
                        "in public error messages."
                    )
                )
            )

            break

    return findings


def check_internal_ip_addresses(body):

    findings = []

    ip_candidates = re.findall(
        r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
        body
    )

    for candidate in ip_candidates:

        try:
            address = ipaddress.ip_address(candidate)

            # Only RFC1918 private IPv4 addresses are reported.
            # Loopback, link-local and public addresses are excluded.
            if (
                address.version == 4
                and any(
                    address in network
                    for network in PRIVATE_IPV4_NETWORKS
                )
            ):

                findings.append(
                    create_finding(
                        issue="Private IP Address Disclosure",
                        severity="Low",
                        evidence=(
                            f"Private IPv4 address detected in response: "
                            f"{address}"
                        ),
                        recommendation=(
                            "Review whether internal network addresses "
                            "need to be exposed to external users."
                        )
                    )
                )

                break

        except ValueError:
            continue

    return findings


def check_directory_listing(body):

    findings = []

    directory_patterns = [
        r"<title>\s*Index of /",
        r"<h1>\s*Index of /",
        r"Directory listing for /"
    ]

    for pattern in directory_patterns:

        if re.search(pattern, body, re.IGNORECASE):

            findings.append(
                create_finding(
                    issue="Possible Directory Listing",
                    severity="Medium",
                    evidence="A recognizable directory listing page was detected.",
                    recommendation=(
                        "Disable directory indexing on the web server "
                        "unless it is intentionally required."
                    )
                )
            )

            break

    return findings


def check_html_comments(body):

    findings = []

    comments = re.findall(
        r"<!--(.*?)-->",
        body,
        re.DOTALL
    )

    sensitive_keywords = [
        "password",
        "secret",
        "api_key",
        "apikey",
        "private key",
        "token",
        "internal"
    ]

    for comment in comments:

        comment_lower = comment.lower()

        if any(keyword in comment_lower for keyword in sensitive_keywords):

            findings.append(
                create_finding(
                    issue="Potentially Sensitive HTML Comment",
                    severity="Low",
                    evidence="An HTML comment contains a sensitive keyword.",
                    recommendation=(
                        "Review HTML comments and remove sensitive "
                        "development notes or credentials."
                    )
                )
            )

            break

    return findings


def read_response_body(response):

    chunks = []
    total_size = 0

    for chunk in response.iter_content(chunk_size=8192):

        if not chunk:
            continue

        remaining = MAX_RESPONSE_SIZE - total_size

        if remaining <= 0:
            break

        chunk = chunk[:remaining]

        chunks.append(chunk)
        total_size += len(chunk)

        if total_size >= MAX_RESPONSE_SIZE:
            break

    raw_body = b"".join(chunks)

    encoding = response.encoding or "utf-8"

    try:
        return raw_body.decode(encoding, errors="replace")
    except (LookupError, TypeError):
        return raw_body.decode("utf-8", errors="replace")


def scan_information_disclosure(url):

    response = None

    try:

        # DNS-pinned connection; redirects are not followed.
        response = safe_get(
            url,
            timeout=TIMEOUT,
            headers={
                "User-Agent": "VulnX-Security-Scanner/1.0"
            }
        )

        content_type = response.headers.get(
            "Content-Type", ""
        ).lower()

        text_types = (
            "text/",
            "application/json",
            "application/xml",
            "application/javascript",
            "application/xhtml+xml"
        )

        body = ""

        if any(content_type.startswith(item) for item in text_types):
            body = read_response_body(response)

        findings = []

        findings.extend(
            check_information_headers(response.headers)
        )

        if body:
            findings.extend(check_debug_information(body))
            findings.extend(check_internal_paths(body))
            findings.extend(check_internal_ip_addresses(body))
            findings.extend(check_directory_listing(body))
            findings.extend(check_html_comments(body))

        return {
            "target": url,
            "status_code": response.status_code,
            "findings_count": len(findings),
            "findings": findings,
            "status": "Completed"
        }

    except SafeConnectionError:

        return {
            "target": url,
            "findings_count": 0,
            "findings": [],
            "status": "Failed",
            "error": "Unable to establish a safe connection to the target."
        }

    except (OSError, ValueError, TypeError, AttributeError):

        return {
            "target": url,
            "findings_count": 0,
            "findings": [],
            "status": "Failed",
            "error": "Unable to process the target response."
        }

    finally:

        if response is not None:
            response.close()