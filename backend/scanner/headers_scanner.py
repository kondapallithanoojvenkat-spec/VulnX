from urllib.parse import urlparse

from backend.scanner.header_analyzer import analyze_headers
from backend.scanner.safe_connection import safe_get, SafeConnectionError


TIMEOUT = 5


def scan_headers(url):

    response = None

    try:

        if not isinstance(url, str) or not url.strip():
            return {
                "target": url,
                "error": "Invalid target URL.",
                "findings": [],
                "status": "Failed"
            }

        try:
            parsed = urlparse(url.strip())
            scheme = parsed.scheme.lower()

        except ValueError:
            return {
                "target": url,
                "error": "Invalid target URL.",
                "findings": [],
                "status": "Failed"
            }

        if scheme not in {"http", "https"}:
            return {
                "target": url,
                "error": "Only HTTP and HTTPS URLs are supported.",
                "findings": [],
                "status": "Failed"
            }

        if not parsed.hostname:
            return {
                "target": url,
                "error": "Invalid target hostname.",
                "findings": [],
                "status": "Failed"
            }

        # Use the secure DNS-pinned connection.
        # Redirects are not followed.
        response = safe_get(
            url,
            timeout=TIMEOUT,
            headers={
                "User-Agent": "VulnX-Security-Scanner/1.0"
            }
        )

        findings = analyze_headers(
            response.headers,
            scheme=scheme
        )

        present = sum(
            1 for item in findings
            if item["status"] == "Present"
        )

        missing = sum(
            1 for item in findings
            if item["status"] == "Missing"
        )

        weak = sum(
            1 for item in findings
            if item["status"] == "Weak Configuration"
        )

        review = sum(
            1 for item in findings
            if item["status"] == "Needs Review"
        )

        return {
            "target": url,
            "http_status": response.status_code,
            "total_headers": len(findings),
            "present": present,
            "missing": missing,
            "weak_configurations": weak,
            "needs_review": review,
            "findings": findings,
            "status": "Completed"
        }

    except SafeConnectionError:

        return {
            "target": url,
            "error": "Unable to establish a safe connection to the target.",
            "findings": [],
            "status": "Failed"
        }

    except (OSError, ValueError, TypeError, AttributeError):

        return {
            "target": url,
            "error": "Unable to process the target response.",
            "findings": [],
            "status": "Failed"
        }

    finally:

        if response is not None:
            response.close()
