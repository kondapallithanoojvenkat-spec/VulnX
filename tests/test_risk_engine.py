import unittest

from backend.scanner.risk_engine import (
    normalize_severity,
    extract_findings,
    calculate_risk_score,
    determine_risk_level,
    count_severities,
    generate_recommendations,
    assess_risk,
)


class RiskEngineTests(unittest.TestCase):

    def test_risk_score(self):
        findings = [
            {"severity": "High"},
            {"severity": "Medium"},
            {"severity": "Low"},
        ]
        self.assertEqual(calculate_risk_score(findings), 45)

    def test_score_capped_at_100(self):
        findings = [{"severity": "Critical"} for _ in range(5)]
        self.assertEqual(calculate_risk_score(findings), 100)

    def test_severity_normalization(self):
        self.assertEqual(normalize_severity(" high "), "High")
        self.assertEqual(normalize_severity("CRITICAL"), "Critical")
        self.assertEqual(normalize_severity("unknown"), "Informational")
        self.assertEqual(normalize_severity(None), "Informational")

    def test_missing_severity(self):
        self.assertEqual(
            normalize_severity(None),
            "Informational"
        )

    def test_risk_levels(self):
        cases = {
            0: "Good",
            10: "Low",
            19: "Low",
            20: "Medium",
            30: "Medium",
            49: "Medium",
            50: "High",
            60: "High",
            79: "High",
            80: "Critical",
            90: "Critical",
        }

        for score, expected in cases.items():
            with self.subTest(score=score):
                self.assertEqual(
                    determine_risk_level(score),
                    expected
                )

    def test_severity_counts(self):
        findings = [
            {"severity": "High"},
            {"severity": "High"},
            {"severity": "Medium"},
            {"severity": "Low"},
        ]

        counts = count_severities(findings)

        self.assertEqual(counts["High"], 2)
        self.assertEqual(counts["Medium"], 1)
        self.assertEqual(counts["Low"], 1)
        self.assertEqual(counts["Critical"], 0)

    def test_invalid_findings_ignored(self):
        findings = [
            {"severity": "High"},
            None,
            "invalid",
            123,
        ]

        self.assertEqual(
            calculate_risk_score(findings),
            25
        )

    def test_extract_findings(self):
        scan_results = {
            "header_analysis": {
                "findings": [{"severity": "High"}]
            },
            "cookie_analysis": {
                "findings": [{"severity": "Medium"}]
            },
            "information_disclosure": {
                "findings": [{"severity": "Low"}]
            },
            "ssl_analysis": {
                "status": "Valid",
                "severity": "Informational"
            },
        }

        findings = extract_findings(scan_results)

        self.assertEqual(len(findings), 4)

    def test_ssl_certificate_failure(self):
        scan_results = {
            "ssl_analysis": {
                "status": "Certificate Verification Failed",
                "severity": "High",
                "recommendation": "Fix certificate validation."
            }
        }

        findings = extract_findings(scan_results)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "High")

    def test_invalid_scan_results(self):
        self.assertEqual(extract_findings(None), [])
        self.assertEqual(extract_findings([]), [])

    def test_invalid_module_data(self):
        scan_results = {
            "header_analysis": "invalid",
            "cookie_analysis": {
                "findings": "invalid"
            },
        }

        self.assertEqual(
            extract_findings(scan_results),
            []
        )

    def test_recommendations_are_unique(self):
        findings = [
            {"recommendation": "Configure CSP."},
            {"recommendation": "Configure CSP."},
            {"recommendation": "Enable HTTPS."},
            {"recommendation": ""},
            {"recommendation": None},
        ]

        recommendations = generate_recommendations(findings)

        self.assertEqual(
            recommendations,
            ["Configure CSP.", "Enable HTTPS."]
        )

    def test_duplicate_recommendations_with_whitespace(self):
        findings = [
            {"recommendation": "Configure CSP."},
            {"recommendation": " Configure CSP. "},
        ]

        recommendations = generate_recommendations(findings)

        self.assertEqual(
            recommendations,
            ["Configure CSP.", " Configure CSP. "]
        )

    def test_complete_assessment(self):
        scan_results = {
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
            "information_disclosure": {
                "findings": [
                    {
                        "issue": "Server Disclosure",
                        "severity": "Low",
                        "recommendation": "Hide server details."
                    }
                ]
            },
            "ssl_analysis": {
                "status": "Valid",
                "severity": "Informational"
            }
        }

        result = assess_risk(scan_results)

        self.assertEqual(result["risk_score"], 45)
        self.assertEqual(result["risk_level"], "Medium")
        self.assertEqual(result["total_findings"], 4)

    def test_empty_assessment(self):
        result = assess_risk({})

        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["risk_level"], "Good")
        self.assertEqual(result["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()
