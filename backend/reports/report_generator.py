from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether
)


def collect_report_findings(scan):

    findings = []

    if not isinstance(scan, dict):
        return findings

    results = scan.get("results", {})

    if not isinstance(results, dict):
        return findings

    modules = [
        "header_analysis",
        "cookie_analysis",
        "information_disclosure"
    ]

    for module in modules:

        module_data = results.get(module, {})

        if not isinstance(module_data, dict):
            continue

        module_findings = module_data.get("findings", [])

        if not isinstance(module_findings, list):
            continue

        for finding in module_findings:

            if not isinstance(finding, dict):
                continue

            findings.append({
                "module": module.replace("_", " ").title(),
                "issue": str(
                    finding.get("issue", "Unspecified issue")
                ),
                "severity": str(
                    finding.get("severity", "Informational")
                ),
                "recommendation": str(
                    finding.get(
                        "recommendation",
                        "Review the affected configuration."
                    )
                )
            })

    ssl_data = results.get("ssl_analysis", {})

    if isinstance(ssl_data, dict) and ssl_data.get("severity"):

        findings.append({
            "module": "SSL/TLS Analysis",
            "issue": str(
                ssl_data.get("status", "SSL/TLS Assessment")
            ),
            "severity": str(ssl_data.get("severity")),
            "recommendation": str(
                ssl_data.get(
                    "recommendation",
                    "Review the SSL/TLS configuration."
                )
            )
        })

    return findings


def count_report_severities(findings):

    severity_names = [
        "Critical",
        "High",
        "Medium",
        "Low",
        "Informational"
    ]

    counts = {
        severity: 0 for severity in severity_names
    }

    for finding in findings:

        if not isinstance(finding, dict):
            continue

        severity = str(
            finding.get("severity", "Informational")
        ).strip().capitalize()

        if severity in counts:
            counts[severity] += 1
        else:
            counts["Informational"] += 1

    return counts


def generate_pdf_report(scan):

    if not isinstance(scan, dict):
        raise ValueError("Invalid scan information.")

    findings = collect_report_findings(scan)
    severity_counts = count_report_severities(findings)

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "VulnXTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=24,
        textColor=colors.HexColor("#17272B"),
        alignment=TA_CENTER,
        spaceAfter=12
    )

    heading_style = ParagraphStyle(
        "VulnXHeading",
        parent=styles["Heading2"],
        fontSize=14,
        textColor=colors.HexColor("#176B70"),
        spaceBefore=15,
        spaceAfter=8
    )

    body_style = ParagraphStyle(
        "VulnXBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
        wordWrap="CJK"
    )

    small_style = ParagraphStyle(
        "VulnXSmall",
        parent=body_style,
        fontSize=8,
        leading=11
    )

    story = []

    story.append(
        Paragraph("VulnX Security Assessment Report", title_style)
    )

    story.append(
        Paragraph(
            "Web Application Vulnerability Scanner",
            ParagraphStyle(
                "VulnXSubtitle",
                parent=body_style,
                alignment=TA_CENTER,
                textColor=colors.HexColor("#68777B")
            )
        )
    )

    story.append(Spacer(1, 18))

    story.append(
        Paragraph("Scan Information", heading_style)
    )

    scan_information = [
        ["Scan ID", escape(str(scan.get("id", "N/A")))],
        ["Target", escape(str(scan.get("target", "N/A")))],
        ["Scan Date", escape(str(scan.get("scanned_at", "N/A")))],
        ["Risk Score", escape(str(scan.get("risk_score", 0))) + " / 100"],
        ["Risk Level", escape(str(scan.get("risk_level", "Unknown")))],
        ["Total Findings", escape(str(scan.get("total_findings", 0)))]
    ]

    information_table = Table(
        scan_information,
        colWidths=[40 * mm, 125 * mm]
    )

    information_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1),
         colors.HexColor("#E8F0F1")),
        ("TEXTCOLOR", (0, 0), (-1, -1),
         colors.HexColor("#243438")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.4,
         colors.HexColor("#CBD5D7")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(information_table)

    story.append(
        Paragraph("Severity Summary", heading_style)
    )

    severity_data = [
        ["Severity", "Findings"]
    ]

    for severity, count in severity_counts.items():
        severity_data.append([severity, str(count)])

    severity_table = Table(
        severity_data,
        colWidths=[100 * mm, 65 * mm]
    )

    severity_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#176B70")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4,
         colors.HexColor("#CBD5D7")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(severity_table)

    story.append(
        Paragraph("Security Findings", heading_style)
    )

    if not findings:

        story.append(
            Paragraph(
                "No findings were recorded by the scanner modules.",
                body_style
            )
        )

    else:

        for index, finding in enumerate(findings, start=1):

            finding_content = [

                Paragraph(
                    f"<b>{index}. "
                    f"{escape(finding['issue'])}</b>",
                    body_style
                ),

                Paragraph(
                    f"<b>Module:</b> "
                    f"{escape(finding['module'])}",
                    small_style
                ),

                Paragraph(
                    f"<b>Severity:</b> "
                    f"{escape(finding['severity'])}",
                    small_style
                ),

                Paragraph(
                    f"<b>Recommendation:</b> "
                    f"{escape(finding['recommendation'])}",
                    small_style
                ),

                Spacer(1, 10)

            ]

            story.append(
                KeepTogether(finding_content)
            )

    story.append(Spacer(1, 15))

    # Keep disclaimer heading and explanation on the same page.
    disclaimer_content = [

        Paragraph(
            "Assessment Disclaimer",
            heading_style
        ),

        Paragraph(
            "This report contains results produced by automated "
            "security checks. Findings are indicators that require "
            "appropriate manual verification. The risk score is a "
            "VulnX-specific heuristic and is not a CVSS score or "
            "a guarantee that a vulnerability is exploitable.",
            small_style
        )

    ]

    story.append(
        KeepTogether(disclaimer_content)
    )

    document.build(story)

    buffer.seek(0)

    return buffer