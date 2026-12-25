import re


def analyze_headers(headers, scheme="https"):

    findings = []

    # Normalize header names and values.
    normalized_headers = {}

    if headers:
        for name, value in headers.items():
            normalized_headers[str(name).lower()] = str(value).strip()

    # 1. Content Security Policy
    csp = normalized_headers.get("content-security-policy")

    if not csp:

        findings.append({
            "header": "Content-Security-Policy",
            "issue": "Missing Content Security Policy",
            "status": "Missing",
            "severity": "Medium",
            "description": "Content Security Policy is missing.",
            "recommendation": "Configure a suitable Content Security Policy."
        })

    else:

        weak_patterns = []
        csp_lower = csp.lower()

        if re.search(r"(?:^|;)\s*[^;]*'unsafe-inline'", csp_lower):
            weak_patterns.append("unsafe-inline")

        if re.search(r"(?:^|;)\s*[^;]*'unsafe-eval'", csp_lower):
            weak_patterns.append("unsafe-eval")

        if re.search(
            r"(?:^|;)\s*(?:default-src|script-src|style-src)\s+\*",
            csp_lower
        ):
            weak_patterns.append("wildcard source")

        if weak_patterns:

            findings.append({
                "header": "Content-Security-Policy",
                "issue": "Weak Content Security Policy",
                "status": "Weak Configuration",
                "severity": "Medium",
                "description": (
                    "Potentially unsafe CSP directives detected: "
                    + ", ".join(weak_patterns)
                ),
                "recommendation": (
                    "Review CSP directives and restrict allowed sources."
                )
            })

        else:

            findings.append({
                "header": "Content-Security-Policy",
                "issue": "Content Security Policy Configured",
                "status": "Present",
                "severity": "Informational",
                "description": (
                    "CSP is configured. Further policy review may be needed."
                ),
                "recommendation": (
                    "Continue reviewing policy sources and directives."
                )
            })

    # 2. HSTS
    hsts = normalized_headers.get("strict-transport-security")

    if scheme.lower() != "https":

        findings.append({
            "header": "Strict-Transport-Security",
            "issue": "HSTS Not Applicable",
            "status": "Not Applicable",
            "severity": "Informational",
            "description": "HSTS is applicable to HTTPS connections.",
            "recommendation": "Evaluate HSTS after HTTPS is configured."
        })

    elif not hsts:

        findings.append({
            "header": "Strict-Transport-Security",
            "issue": "Missing HSTS Header",
            "status": "Missing",
            "severity": "Medium",
            "description": "HSTS header is missing.",
            "recommendation": "Configure HSTS for the HTTPS website."
        })

    else:

        max_age_match = re.search(
            r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)",
            hsts,
            re.IGNORECASE
        )

        if not max_age_match or int(max_age_match.group(1)) == 0:

            findings.append({
                "header": "Strict-Transport-Security",
                "issue": "Weak HSTS Configuration",
                "status": "Weak Configuration",
                "severity": "Medium",
                "description": (
                    "HSTS max-age is missing, invalid, or set to zero."
                ),
                "recommendation": (
                    "Configure an appropriate positive max-age value."
                )
            })

        else:

            findings.append({
                "header": "Strict-Transport-Security",
                "issue": "HSTS Configured",
                "status": "Present",
                "severity": "Informational",
                "description": "HSTS configuration detected.",
                "recommendation": (
                    "Review max-age and deployment requirements."
                )
            })

    # 3. X-Frame-Options
    xfo = normalized_headers.get("x-frame-options")

    if not xfo:

        findings.append({
            "header": "X-Frame-Options",
            "issue": "Missing X-Frame-Options",
            "status": "Missing",
            "severity": "Medium",
            "description": "Clickjacking protection header is missing.",
            "recommendation": (
                "Configure X-Frame-Options or CSP frame-ancestors."
            )
        })

    elif xfo.upper() not in ["DENY", "SAMEORIGIN"]:

        findings.append({
            "header": "X-Frame-Options",
            "issue": "Weak X-Frame-Options",
            "status": "Weak Configuration",
            "severity": "Medium",
            "description": "Unexpected X-Frame-Options value.",
            "recommendation": "Use DENY or SAMEORIGIN where appropriate."
        })

    else:

        findings.append({
            "header": "X-Frame-Options",
            "issue": "X-Frame-Options Configured",
            "status": "Present",
            "severity": "Informational",
            "description": "Recognized X-Frame-Options value.",
            "recommendation": "Maintain framing protection."
        })

    # 4. X-Content-Type-Options
    xcto = normalized_headers.get("x-content-type-options")

    if not xcto:

        findings.append({
            "header": "X-Content-Type-Options",
            "issue": "Missing X-Content-Type-Options",
            "status": "Missing",
            "severity": "Low",
            "description": "MIME sniffing protection is missing.",
            "recommendation": "Set X-Content-Type-Options to nosniff."
        })

    elif xcto.lower() != "nosniff":

        findings.append({
            "header": "X-Content-Type-Options",
            "issue": "Weak X-Content-Type-Options",
            "status": "Weak Configuration",
            "severity": "Low",
            "description": "Unexpected header value.",
            "recommendation": "Use the nosniff value."
        })

    else:

        findings.append({
            "header": "X-Content-Type-Options",
            "issue": "X-Content-Type-Options Configured",
            "status": "Present",
            "severity": "Informational",
            "description": "MIME sniffing protection detected.",
            "recommendation": "Maintain this configuration."
        })

    # 5. Referrer Policy
    referrer = normalized_headers.get("referrer-policy")

    valid_referrer_policies = {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url"
    }

    weak_referrer_policies = {
        "unsafe-url",
        "no-referrer-when-downgrade"
    }

    if not referrer:

        findings.append({
            "header": "Referrer-Policy",
            "issue": "Missing Referrer Policy",
            "status": "Missing",
            "severity": "Low",
            "description": "Referrer policy is missing.",
            "recommendation": (
                "Consider strict-origin-when-cross-origin."
            )
        })

    else:

        # Browsers can process multiple policy values.
        policy_values = [
            item.strip().lower()
            for item in referrer.split(",")
            if item.strip()
        ]

        valid_values = [
            item for item in policy_values
            if item in valid_referrer_policies
        ]

        if not valid_values:

            findings.append({
                "header": "Referrer-Policy",
                "issue": "Invalid Referrer Policy",
                "status": "Weak Configuration",
                "severity": "Low",
                "description": "Unrecognized Referrer-Policy value.",
                "recommendation": (
                    "Configure a recognized Referrer-Policy value."
                )
            })

        elif any(
            item in weak_referrer_policies
            for item in valid_values
        ):

            findings.append({
                "header": "Referrer-Policy",
                "issue": "Weak Referrer Policy",
                "status": "Needs Review",
                "severity": "Low",
                "description": (
                    "Referrer policy may expose excess information."
                ),
                "recommendation": (
                    "Review whether a more restrictive policy is appropriate."
                )
            })

        else:

            findings.append({
                "header": "Referrer-Policy",
                "issue": "Referrer Policy Configured",
                "status": "Present",
                "severity": "Informational",
                "description": "Recognized Referrer-Policy value detected.",
                "recommendation": (
                    "Review against application requirements."
                )
            })

    # 6. Permissions Policy
    permissions = normalized_headers.get("permissions-policy")

    if not permissions:

        findings.append({
            "header": "Permissions-Policy",
            "issue": "Missing Permissions Policy",
            "status": "Missing",
            "severity": "Low",
            "description": "Permissions Policy is missing.",
            "recommendation": (
                "Restrict browser features that the application does not need."
            )
        })

    else:

        findings.append({
            "header": "Permissions-Policy",
            "issue": "Permissions Policy Configured",
            "status": "Present",
            "severity": "Informational",
            "description": "Permissions Policy detected.",
            "recommendation": (
                "Review allowed features and origins."
            )
        })

    return findings