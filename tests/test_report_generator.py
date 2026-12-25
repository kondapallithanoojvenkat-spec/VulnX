import unittest
from io import BytesIO

from reportlab.pdfbase.pdfmetrics import stringWidth

from backend.reports.report_generator import (
    collect_report_findings,
    count_report_severities,
    generate_pdf_report,
)


class ReportGeneratorTests(unittest.TestCase):

    def setUp(self):
        self.scan = {
            "id": 1,
            "target": "http://127.0.0.1:5000",
            "scanned_at": "2026-12-23T10:00:00+00:00",
            "risk_score": 45,
            "risk_level": "Medium",
            "total_findings": 2,
            "results": {
                "header_analysis": {
                    "findings": [
                        {
                            "issue": "Missing CSP",
                            "severity": "High",
                            "recommendation": "Configure CSP."
                        }
                    ]
                },
                "cookie_analysis": {
                    "findings": [
                        {
                            "issue": "Missing HttpOnly",
                            "severity": "Medium",
                            "recommendation": "Enable HttpOnly."
                        }
                    ]
                },
                "ssl_analysis": {
                    "status": "Valid",
                    "severity": "Informational"
                }
            }
        }

    def test_collect_findings(self):
        findings = collect_report_findings(self.scan)
        self.assertEqual(len(findings), 3)

    def test_severity_counts(self):
        findings = collect_report_findings(self.scan)
        counts = count_report_severities(findings)

        self.assertEqual(counts["High"], 1)
        self.assertEqual(counts["Medium"], 1)
        self.assertEqual(counts["Informational"], 1)

    def test_empty_findings(self):
        scan = {"results": {}}
        findings = collect_report_findings(scan)

        self.assertEqual(findings, [])

    def test_invalid_module_data(self):
        scan = {
            "results": {
                "header_analysis": "invalid",
                "cookie_analysis": {
                    "findings": "invalid"
                }
            }
        }

        self.assertEqual(collect_report_findings(scan), [])

    def test_invalid_finding_ignored(self):
        scan = {
            "results": {
                "header_analysis": {
                    "findings": [
                        None,
                        "invalid",
                        {"issue": "Valid finding", "severity": "Low"}
                    ]
                }
            }
        }

        findings = collect_report_findings(scan)
        self.assertEqual(len(findings), 1)

    def test_unknown_severity(self):
        findings = [
            {"severity": "Unknown"},
            {"severity": "High"}
        ]

        counts = count_report_severities(findings)

        self.assertEqual(counts["Informational"], 1)
        self.assertEqual(counts["High"], 1)

    def test_missing_recommendation(self):
        scan = {
            "results": {
                "header_analysis": {
                    "findings": [
                        {"issue": "Missing CSP", "severity": "High"}
                    ]
                }
            }
        }

        findings = collect_report_findings(scan)

        self.assertEqual(
            findings[0]["recommendation"],
            "Review the affected configuration."
        )

    def test_pdf_generation(self):
        pdf = generate_pdf_report(self.scan)

        self.assertIsInstance(pdf, BytesIO)
        self.assertTrue(pdf.getvalue().startswith(b"%PDF"))
        self.assertGreater(len(pdf.getvalue()), 1000)

    def test_empty_report_generation(self):
        pdf = generate_pdf_report({
            "id": 2,
            "target": "http://127.0.0.1:5000",
            "results": {}
        })

        self.assertTrue(pdf.getvalue().startswith(b"%PDF"))

    def test_special_characters(self):
        scan = {
            "results": {
                "header_analysis": {
                    "findings": [
                        {
                            "issue": "Unsafe <script> & injection",
                            "severity": "High",
                            "recommendation": "Review <script> & configuration."
                        }
                    ]
                }
            }
        }

        pdf = generate_pdf_report(scan)

        self.assertTrue(pdf.getvalue().startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
