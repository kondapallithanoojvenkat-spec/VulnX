from flask import (
    Flask,
    render_template,
    request,
    jsonify,
    send_file,
    Response
)

import os
from pathlib import Path
from xml.sax.saxutils import escape

from dotenv import load_dotenv

# Load environment variables before importing database modules
BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

from backend.scanner.url_validator import validate_url
from backend.scanner.headers_scanner import scan_headers
from backend.scanner.ssl_scanner import scan_ssl
from backend.scanner.cookie_scanner import scan_cookies
from backend.scanner.info_disclosure_scanner import scan_information_disclosure
from backend.scanner.risk_engine import assess_risk

from backend.database.db import (
    init_db,
    save_scan,
    get_recent_scans,
    get_scan_by_id
)

from backend.reports.report_generator import (
    collect_report_findings,
    count_report_severities,
    generate_pdf_report
)

from backend.seo.helpers import get_canonical_url

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


# ==========================================
# INITIALIZE FLASK APPLICATION
# ==========================================

app = Flask(
    __name__,
    template_folder="frontend/templates",
    static_folder="frontend/static"
)

# Flask security configuration

IS_PRODUCTION = os.environ.get("RENDER", "").lower() == "true"

SECRET_KEY = os.environ.get("FLASK_SECRET_KEY")

if IS_PRODUCTION and not SECRET_KEY:
    raise RuntimeError(
        "FLASK_SECRET_KEY must be configured in production."
    )

if not SECRET_KEY:
    SECRET_KEY = os.urandom(32).hex()

app.config["SECRET_KEY"] = SECRET_KEY

app.config["SITE_URL"] = os.environ.get(
    "VULNX_SITE_URL", ""
).rstrip("/")

# Secure session cookies
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Limit incoming request size
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

# Limit incoming request size
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


# ==========================================
# RATE LIMITING
# ==========================================

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["100 per hour"],
    storage_uri="memory://"
)


# ==========================================
# INITIALIZE DATABASE
# ==========================================

# ==========================================
# INITIALIZE DATABASE
# ==========================================

import threading

_db_initialized = False
_db_init_lock = threading.Lock()


@app.before_request
def ensure_database_initialized():
    global _db_initialized

    # Unit tests use mocked database functions.
    if app.testing:
        return

    if _db_initialized:
        return

    with _db_init_lock:
        if not _db_initialized:
            init_db()
            _db_initialized = True

# ==========================================
# SECURITY HEADERS
# ==========================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )

    if IS_PRODUCTION:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000"
        )

    return response


# ==========================================
# ERROR HANDLERS
# ==========================================

@app.errorhandler(404)
def page_not_found(error):

    return render_template("404.html"), 404


@app.errorhandler(500)
def internal_server_error(error):

    if IS_PRODUCTION:
        app.logger.error("Internal server error occurred.")
    else:
        app.logger.exception("Internal server error: %s", error)

    return render_template("500.html"), 500


# ==========================================
# HOME PAGE
# ==========================================

@app.route("/")
def home():

    return render_template(
        "index.html",
        is_production=IS_PRODUCTION
    )


# ==========================================
# LEGAL PAGES
# ==========================================

@app.route("/privacy-policy")
def privacy_policy():

    return render_template("privacy-policy.html")


@app.route("/terms-and-conditions")
def terms_and_conditions():

    return render_template("terms.html")


@app.route("/privacy")
def privacy():

    return render_template("privacy.html")


@app.route("/terms")
def terms():

    return render_template("terms.html")


@app.route("/cookies")
def cookies():

    return render_template("cookies.html")


# ==========================================
# API: SECURITY SCAN
# ==========================================

@app.route("/api/scan", methods=["POST"])
@limiter.limit("10 per minute")
def api_scan():

    data = request.get_json(silent=True)

    # Validate JSON object
    if not isinstance(data, dict):

        return jsonify({
            "success": False,
            "error": "Invalid JSON request. A JSON object is required."
        }), 400

    # Validate target
    target = data.get("target")

    if not isinstance(target, str):

        return jsonify({
            "success": False,
            "error": "Target must be a string."
        }), 400

    target = target.strip()

    if not target:

        return jsonify({
            "success": False,
            "error": "Target URL cannot be empty."
        }), 400

    if len(target) > 2048:

        return jsonify({
            "success": False,
            "error": "Target URL is too long."
        }), 400

    # Validate URL
    is_valid, message = validate_url(target)

    if not is_valid:

        return jsonify({
            "success": False,
            "error": message
        }), 400

    try:

        # HTTP Security Headers
        header_results = scan_headers(target)

        # SSL/TLS Configuration
        ssl_results = scan_ssl(target)

        # Cookie Security
        cookie_results = scan_cookies(target)

        # Information Disclosure
        info_results = scan_information_disclosure(target)

        # Combine scan results
        scan_results = {
            "target": target,
            "header_analysis": header_results,
            "ssl_analysis": ssl_results,
            "cookie_analysis": cookie_results,
            "information_disclosure": info_results
        }

        # Calculate risk assessment
        risk_results = assess_risk(scan_results)

        # Save scan in database
        scan_id = save_scan(
            target,
            risk_results,
            scan_results
        )

        # Retrieve saved scan
        saved_scan = get_scan_by_id(scan_id)

        if saved_scan is None:

            raise RuntimeError(
                "Saved scan could not be retrieved."
            )

        return jsonify({

            "scan_id": scan_id,

            "scanned_at": saved_scan["scanned_at"],

            "target": target,

            "header_analysis": header_results,

            "ssl_analysis": ssl_results,

            "cookie_analysis": cookie_results,

            "information_disclosure": info_results,

            "risk_assessment": risk_results

        }), 200
    except Exception:

        if IS_PRODUCTION:
            app.logger.error("Scan failed due to an internal error.")
        else:
            app.logger.exception("Scan failed")

        return jsonify({
            "success": False,
            "error": "An internal error occurred during scanning."
        }), 500


# ==========================================
# API: SCAN HISTORY
# ==========================================

@app.route("/api/scans", methods=["GET"])
def api_scan_history():

    scans = get_recent_scans()

    return jsonify({
        "total": len(scans),
        "scans": scans
    })


# ==========================================
# API: SINGLE SCAN DETAILS
# ==========================================

@app.route("/api/scans/<int:scan_id>", methods=["GET"])
def api_scan_detail(scan_id):

    scan = get_scan_by_id(scan_id)

    if scan is None:
        return jsonify({
            "error": "Scan record not found."
        }), 404

    return jsonify(scan)


# ==========================================
# SCAN HISTORY PAGE
# ==========================================

@app.route("/scan-history")
def scan_history():

    scans = get_recent_scans()

    return render_template(
        "scan_history.html",
        scans=scans
    )


# ==========================================
# INDIVIDUAL SCAN DETAILS
# ==========================================

@app.route("/scan-history/<int:scan_id>")
def scan_detail(scan_id):

    scan = get_scan_by_id(scan_id)

    if scan is None:
        return render_template("404.html"), 404

    return render_template(
        "scan_detail.html",
        scan=scan
    )


# ==========================================
# HTML SCAN REPORT
# ==========================================

@app.route("/scan-history/<int:scan_id>/report")
def html_report(scan_id):

    scan = get_scan_by_id(scan_id)

    if scan is None:
        return render_template("404.html"), 404

    findings = collect_report_findings(scan)

    severity_counts = count_report_severities(findings)

    return render_template(
        "scan_report.html",
        scan=scan,
        findings=findings,
        severity_counts=severity_counts
    )


# ==========================================
# PDF SCAN REPORT
# ==========================================

@app.route("/scan-history/<int:scan_id>/report/pdf")
def download_pdf_report(scan_id):

    scan = get_scan_by_id(scan_id)

    if scan is None:
        return jsonify({
            "error": "Scan record not found."
        }), 404

    pdf_buffer = generate_pdf_report(scan)

    filename = f"VulnX_Scan_Report_{scan_id}.pdf"

    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename
    )


# ==========================================
# ABOUT PAGE
# ==========================================

@app.route("/about")
def about():

    canonical_url = get_canonical_url(
        app.config["SITE_URL"],
        "/about"
    )

    return render_template(
        "about.html",
        canonical_url=canonical_url
    )


# ==========================================
# METHODOLOGY PAGE
# ==========================================

@app.route("/methodology")
def methodology():

    canonical_url = get_canonical_url(
        app.config["SITE_URL"],
        "/methodology"
    )

    return render_template(
        "methodology.html",
        canonical_url=canonical_url
    )


# ==========================================
# SITEMAP.XML
# ==========================================

@app.route("/sitemap.xml")
def sitemap():

    site_url = app.config["SITE_URL"]

    if not site_url:

        return Response(
            "Sitemap unavailable until a production domain is configured.",
            status=503,
            mimetype="text/plain"
        )

    pages = [
        "",
        "/about",
        "/methodology"
    ]

    xml_pages = []

    for page in pages:

        page_url = escape(
            f"{site_url}{page}"
        )

        xml_pages.append(
            f"<url><loc>{page_url}</loc></url>"
        )

    xml_content = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        + "".join(xml_pages)
        + "</urlset>"
    )

    return Response(
        xml_content,
        mimetype="application/xml"
    )


# ==========================================
# LLMS.TXT
# ==========================================

@app.route("/llms.txt")
def llms_file():

    file_path = Path(app.root_path) / "llms.txt"

    if not file_path.is_file():

        return "File not found.", 404

    return Response(
        file_path.read_text(encoding="utf-8"),
        mimetype="text/plain"
    )


# ==========================================
# ROOT ROBOTS.TXT
# ==========================================

@app.route("/robots.txt")
def robots_file():

    file_path = (
        Path(app.root_path)
        / "frontend"
        / "static"
        / "robots.txt"
    )

    if not file_path.is_file():

        return "File not found.", 404

    return Response(
        file_path.read_text(encoding="utf-8"),
        mimetype="text/plain"
    )


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )