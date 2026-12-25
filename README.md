# VulnX – Web Application Vulnerability Scanner

VulnX is a Python-based web application security assessment tool designed to identify common web security misconfigurations and provide actionable security recommendations.

It evaluates multiple aspects of web security and presents findings through an interactive dashboard, scan history and downloadable HTML and PDF reports.

> Project status: Under development and security validation.

## Features

- HTTP security header analysis
- SSL/TLS configuration assessment
- Cookie security attribute analysis
- Information disclosure detection
- Risk scoring and severity classification
- Actionable security recommendations
- Scan history management
- Detailed security findings
- HTML security report generation
- PDF report generation
- Responsive dashboard interface

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML5, CSS3, JavaScript |
| Database | PostgreSQL (pg8000) |
| Rate Limiting | Flask-Limiter |
| PDF Reporting | ReportLab |
| TLS Certificate Validation | Certifi |
| Application Server | Gunicorn |
| Testing | Python unittest, pytest |

## Project Architecture

```text
VulnX/
|
|-- app.py
|-- requirements.txt
|-- requirements-dev.txt
|-- render.yaml
|-- README.md
|-- .gitignore
|-- .env.example
|-- llms.txt
|
|-- backend/
|   |
|   |-- database/
|   |   |-- db.py
|   |   |-- __init__.py
|   |
|   |-- reports/
|   |   |-- report_generator.py
|   |   |-- __init__.py
|   |
|   |-- scanner/
|   |   |-- cookie_scanner.py
|   |   |-- headers_scanner.py
|   |   |-- header_analyzer.py
|   |   |-- info_disclosure_scanner.py
|   |   |-- risk_engine.py
|   |   |-- safe_connection.py
|   |   |-- ssl_scanner.py
|   |   |-- url_validator.py
|   |
|   |-- seo/
|       |-- helpers.py
|
|-- frontend/
|   |
|   |-- static/
|   |   |-- css/
|   |   |-- js/
|   |   |-- images/
|   |   |-- robots.txt
|   |
|   |-- templates/
|
|-- tests/
    |-- test_api.py
    |-- test_cookie_scanner.py
    |-- test_database.py
    |-- test_headers_scanner.py
    |-- test_header_analyzer.py
    |-- test_info_disclosure.py
    |-- test_report_generator.py
    |-- test_risk_engine.py
    |-- test_safe_connection.py
    |-- test_security.py
    |-- test_ssl_scanner.py
    |-- test_url_validator.py
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/kondapallithanoojvenkat-spec/VulnX.git
cd VulnX
```

### 2. Create a virtual environment

```powershell
python -m venv .venv
```

### 3. Activate the virtual environment

```powershell
.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```powershell
python -m pip install -r requirements-dev.txt
```

## Running the Application

Start the Flask application:

```powershell
python app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

## Running Tests

Execute the complete automated test suite:

```powershell
python -m unittest discover -s tests -v
```

Check dependency consistency:

```powershell
python -m pip check
```

## Risk Assessment

VulnX uses a custom severity-weighted risk scoring system to help prioritize identified security findings.

Severity categories:

- Critical
- High
- Medium
- Low
- Informational

The risk score is a project-specific heuristic and is not an official CVSS score.

## Security and Responsible Usage

VulnX is intended for educational purposes and authorized security assessments.

- Only assess applications you own or have explicit permission to test.
- Do not use the scanner against unauthorized websites.
- Keep the scanner restricted to localhost during development.
- Do not enable unrestricted public target scanning.
- Review findings manually before making security decisions.
- Maintain secure configuration and environment variables.

## Limitations

- Automated scanning may produce false positives and false negatives.
- Findings require manual verification.
- Risk scores are estimates based on custom project methodology.
- PostgreSQL availability and connection reliability depend on the configured database provider.
- Public deployment requires additional security validation.

## Testing Status

The project has successfully completed a combined automated test run with:

**180 tests passed.**

Further production security validation and deployment testing remain necessary.

## Future Improvements

- Enhanced security detection capabilities
- Additional vulnerability assessment modules
- Improved reporting and analytics
- Production deployment validation
- Further automated security testing

## License

License information will be added before public repository publication.