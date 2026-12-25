from urllib.parse import urlparse

from backend.scanner.safe_connection import safe_get, SafeConnectionError


TIMEOUT = 5

VALID_SAMESITE_VALUES = {
    "lax",
    "strict",
    "none"
}


def analyze_cookies(response):

    findings = []

    for cookie in response.cookies:

        cookie_name = cookie.name

        rest_attributes = {
            str(key).lower(): value
            for key, value in getattr(cookie, "_rest", {}).items()
        }

        secure = bool(cookie.secure)
        httponly = "httponly" in rest_attributes

        samesite_value = rest_attributes.get("samesite")

        if not secure:
            findings.append({
                "cookie": cookie_name,
                "issue": "Missing Secure Attribute",
                "severity": "Medium",
                "recommendation": (
                    "Add the Secure attribute so the cookie "
                    "is transmitted only over HTTPS."
                )
            })

        if not httponly:
            findings.append({
                "cookie": cookie_name,
                "issue": "Missing HttpOnly Attribute",
                "severity": "Medium",
                "recommendation": (
                    "Add the HttpOnly attribute to prevent "
                    "JavaScript access to the cookie."
                )
            })

        if samesite_value is None:

            findings.append({
                "cookie": cookie_name,
                "issue": "Missing SameSite Attribute",
                "severity": "Low",
                "recommendation": (
                    "Configure SameSite=Lax or Strict "
                    "where appropriate."
                )
            })

        elif str(samesite_value).strip().lower() not in VALID_SAMESITE_VALUES:

            findings.append({
                "cookie": cookie_name,
                "issue": "Invalid SameSite Attribute",
                "severity": "Low",
                "recommendation": (
                    "Use a valid SameSite value: "
                    "Strict, Lax, or None."
                )
            })

        elif (
            str(samesite_value).strip().lower() == "none"
            and not secure
        ):

            findings.append({
                "cookie": cookie_name,
                "issue": "SameSite None Without Secure",
                "severity": "Medium",
                "recommendation": (
                    "Cookies using SameSite=None must also "
                    "include the Secure attribute."
                )
            })

        if cookie.expires is None:

            findings.append({
                "cookie": cookie_name,
                "issue": "Session Cookie",
                "severity": "Informational",
                "recommendation": (
                    "Review whether a persistent expiration "
                    "time is required."
                )
            })

    return findings


def scan_cookies(url):

    response = None

    try:

        if not isinstance(url, str) or not url.strip():
            return {
                "target": url,
                "cookies_found": 0,
                "findings": [],
                "status": "Failed",
                "error": "Invalid target URL."
            }

        try:
            parsed = urlparse(url.strip())

        except ValueError:
            return {
                "target": url,
                "cookies_found": 0,
                "findings": [],
                "status": "Failed",
                "error": "Invalid target URL."
            }

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            return {
                "target": url,
                "cookies_found": 0,
                "findings": [],
                "status": "Failed",
                "error": "Invalid target URL."
            }

        # Secure DNS-pinned connection.
        # Redirects are not followed.
        response = safe_get(
            url,
            timeout=TIMEOUT,
            headers={
                "User-Agent": "VulnX-Security-Scanner/1.0"
            }
        )

        findings = analyze_cookies(response)

        return {
            "target": url,
            "cookies_found": len(response.cookies),
            "findings": findings,
            "status": "Completed"
        }

    except SafeConnectionError:

        return {
            "target": url,
            "cookies_found": 0,
            "findings": [],
            "status": "Failed",
            "error": "Unable to establish a safe connection to the target."
        }

    except (OSError, ValueError, TypeError, AttributeError):

        return {
            "target": url,
            "cookies_found": 0,
            "findings": [],
            "status": "Failed",
            "error": "Unable to process cookie information."
        }

    finally:

        if response is not None:
            response.close()
