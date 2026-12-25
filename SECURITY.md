# VulnX Security Policy

## Security Overview

VulnX is a Python-based web security scanner designed to analyze HTTP security headers, SSL/TLS configuration, cookies, and information disclosure.

Security is an important part of the project's development and maintenance.

## Dependency Security Advisory

### CVE-2026-137940 - Pillow

- Package: Pillow
- Installed version: 13.0.0
- Severity: Moderate
- CVSS score: 5.7
- Affected versions: Pillow versions up to and including 13.0.0
- Affected component: ImageMath integer division and modulo operations.
- Impact: Potential denial of service caused by an application crash.
- Dependency relationship: Pillow is required by ReportLab 5.1.3.
- Patched version: No patched version currently listed in the official GitHub advisory.

Official advisory:
https://github.com/advisories/GHSA-rr9w-vmjp-9cg9

### Current Assessment

VulnX does not directly import Pillow or use its ImageMath functionality in its application source code, based on the current source review.

Pillow remains installed because it is a dependency of ReportLab, which VulnX uses to generate PDF scan reports.

The vulnerability requires specific ImageMath integer division or modulo operations involving crafted image data.

No direct ImageMath usage was identified during the application source review.

This reduces the apparent exposure but does not establish that the dependency is entirely risk-free.

### Mitigation

1. Retain the dependency required by ReportLab.
2. Do not invoke Pillow ImageMath operations on untrusted input.
3. Do not introduce unnecessary image-processing functionality.
4. Monitor official Pillow security advisories for a patched release.
5. Upgrade Pillow when a confirmed fixed release becomes available.
6. Run dependency audits and automated tests after dependency updates.

The vulnerability remains documented until a patched dependency is available and verified.

## Dependency Verification

Latest dependency audit:

- pip-audit: One known vulnerability identified in Pillow 13.0.0.
- pip check: No broken requirements found.
- ReportLab version: 5.1.3.
- PDF report generation: Verified successfully.

## Security Testing

VulnX currently includes automated tests covering:

- URL validation.
- SSRF protection and safe connections.
- HTTP security headers.
- Cookie security.
- SSL/TLS scanning.
- Risk assessment.
- API input validation.
- Error handling.
- Database operations.
- PDF report generation.

Latest recorded test result: 209 tests passed.

## Reporting Security Issues

If you discover a security vulnerability in VulnX, please report it privately to the repository maintainer rather than publishing exploit details.

## Responsible Use

VulnX is intended for authorized security testing and educational purposes.

Only scan systems you own or have explicit permission to assess.
