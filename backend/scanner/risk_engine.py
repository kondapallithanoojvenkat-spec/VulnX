from collections import Counter


SEVERITY_WEIGHTS = {
    "Critical": 40,
    "High": 25,
    "Medium": 15,
    "Low": 5,
    "Informational": 0
}


def normalize_severity(severity):

    if not isinstance(severity, str):
        return "Informational"

    normalized = severity.strip().capitalize()

    if normalized not in SEVERITY_WEIGHTS:
        return "Informational"

    return normalized


def extract_findings(scan_results):

    findings = []

    if not isinstance(scan_results, dict):
        return findings

    modules = [
        "header_analysis",
        "cookie_analysis",
        "information_disclosure"
    ]

    for module in modules:

        module_data = scan_results.get(module, {})

        if not isinstance(module_data, dict):
            continue

        module_findings = module_data.get("findings", [])

        if not isinstance(module_findings, list):
            continue

        for finding in module_findings:

            if isinstance(finding, dict):
                findings.append(finding)

    # SSL scanner
    ssl_data = scan_results.get("ssl_analysis", {})

    if isinstance(ssl_data, dict):

        ssl_severity = ssl_data.get("severity")

        if ssl_severity:

            findings.append({
                "issue": ssl_data.get(
                    "status",
                    "SSL/TLS Configuration"
                ),
                "severity": ssl_severity,
                "recommendation": ssl_data.get(
                    "recommendation",
                    "Review the SSL/TLS configuration."
                )
            })

    return findings


def calculate_risk_score(findings):

    total_score = 0

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        severity = normalize_severity(
            finding.get("severity")
        )

        total_score += SEVERITY_WEIGHTS[severity]

    return min(total_score, 100)


def determine_risk_level(score):

    if score >= 80:
        return "Critical"

    elif score >= 50:
        return "High"

    elif score >= 20:
        return "Medium"

    elif score > 0:
        return "Low"

    return "Good"


def count_severities(findings):

    counts = Counter({
        severity: 0
        for severity in SEVERITY_WEIGHTS
    })

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        severity = normalize_severity(
            finding.get("severity")
        )

        counts[severity] += 1

    return dict(counts)


def generate_recommendations(findings):

    recommendations = []

    seen = set()

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        recommendation = finding.get("recommendation")

        if (
            isinstance(recommendation, str)
            and recommendation.strip()
            and recommendation not in seen
        ):

            recommendations.append(recommendation)
            seen.add(recommendation)

    return recommendations


def assess_risk(scan_results):

    findings = extract_findings(scan_results)

    score = calculate_risk_score(findings)

    risk_level = determine_risk_level(score)

    severity_counts = count_severities(findings)

    recommendations = generate_recommendations(findings)

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "recommendations": recommendations
    }