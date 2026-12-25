# VulnX Security Policy

## Security Overview

VulnX is a Python-based web security scanner designed to analyze HTTP security headers, SSL/TLS configuration, cookies, and information disclosure.

Security is an important part of the project's development and maintenance.

## Dependency Security Advisory

### CVE-2026-137940 – Pillow

- Package: Pillow
- Installed version: 13.0.0
- Severity: Medium
- Affected component: ImageMath integer division and modulo operations.
- Impact: Potential application denial of service.
- Dependency relationship: Pillow is required by ReportLab 5.1.3.

### Current Assessment

VulnX does not directly import Pillow or use its ImageMath functionality in its application source code, based on the current source review.

Pillow remains installed because it is a dependency of ReportLab, which VulnX uses to generate PDF scan reports.

The vulnerability requires specific ImageMath operations involving crafted image data. No such functionality is intentionally used by VulnX.

This reduces the apparent exposure but does not establish that the dependency is entirely risk-free.

### Mitigation

1. Retain the dependency required by ReportLab.
2. Do not invoke Pillow ImageMath operations on untrusted input.
3. Do not introduce unnecessary image-processing functionality.
4. Monitor official Pillow security advisories for a patched release.
5. Upgrade and retest when a confirmed fixed release becomes available.

The vulnerability remains documented until a patched dependency is available and verified.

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

Latest recorded test result: 180 tests passed.

## Reporting Security Issues

If you discover a security vulnerability in VulnX, please report it privately to the repository maintainer rather than publishing exploit details.

## Responsible Use

VulnX is intended for authorized security testing and educational purposes.

Only scan systems you own or have explicit permission to assess.