from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import requests
import socket
import ipaddress
from urllib.parse import urlparse
import os
import sqlite3
import datetime

app = Flask(__name__, static_folder=".", static_url_path="")
CORS(app)

print("=" * 60)
print("🛡️   C L O U D - S H I E L D   V 2 :   G L O B A L   A U D I T O R   🛡️")
print("=" * 60)



DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "search_logs.db")

ADMIN_KEY = os.environ.get("ADMIN_KEY", "change-me-before-deploying")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS search_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            ip_address TEXT,
            target_url TEXT,
            user_agent TEXT
        )
    """)
    conn.commit()
    conn.close()


def log_search(target_url):
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "INSERT INTO search_logs (timestamp, ip_address, target_url, user_agent) VALUES (?, ?, ?, ?)",
            (
                datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z",
                request.headers.get("X-Forwarded-For", request.remote_addr),
                target_url,
                request.headers.get("User-Agent", ""),
            ),
        )
        conn.commit()
        conn.close()
    except Exception as e:
        # Logging should never break the actual audit feature.
        print(f"[log_search] Failed to log search: {e}")


init_db()


def is_safe_public_url(target_url):

    try:
        parsed = urlparse(target_url)
    except Exception:
        return False, "Invalid URL format."

    if parsed.scheme not in ("http", "https"):
        return False, "Only http:// and https:// URLs are allowed."

    hostname = parsed.hostname
    if not hostname:
        return False, "URL must include a valid hostname."

    # Resolve hostname to IP and block private/reserved ranges.
    try:
        resolved_ip = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(resolved_ip)
    except (socket.gaierror, ValueError):
        return False, "Could not resolve hostname."

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    ):
        return False, "Scanning private, internal, or reserved network addresses is not allowed."

    return True, None


def audit_security(target_url):
    """Audit defensive OWASP-recommended security headers for any public target."""

    safe, error = is_safe_public_url(target_url)
    if not safe:
        return None, error

    results = []

    try:
        response = requests.get(
            target_url,
            timeout=5,
            allow_redirects=False,  # avoid silently following redirects into private IPs
            headers={"User-Agent": "Cloud-Shield-v2-Auditor"},
        )
        headers = response.headers

        # 1. Server Banner Disclosure
        server_header = headers.get("Server", "Hidden (Secure)")
        results.append({
            "check": "Server Banner Disclosure",
            "status": "PASS" if server_header == "Hidden (Secure)" or len(server_header) < 15 else "WARN",
            "details": f"Server header value: {server_header}"
        })

        # 2. Content-Security-Policy
        has_csp = "Content-Security-Policy" in headers
        results.append({
            "check": "Content Security Policy (CSP)",
            "status": "PASS" if has_csp else "FAIL",
            "details": "CSP Header configured" if has_csp else "Missing CSP Header"
        })

        # 3. X-Content-Type-Options
        has_nosniff = headers.get("X-Content-Type-Options") == "nosniff"
        results.append({
            "check": "MIME Sniffing Protection",
            "status": "PASS" if has_nosniff else "FAIL",
            "details": "X-Content-Type-Options is set to nosniff" if has_nosniff else "Missing or improper X-Content-Type-Options"
        })

        # 4. Strict-Transport-Security (HSTS)
        has_hsts = "Strict-Transport-Security" in headers
        results.append({
            "check": "HTTP Strict Transport Security (HSTS)",
            "status": "PASS" if has_hsts else "FAIL",
            "details": "HSTS Header configured" if has_hsts else "Missing HSTS Header"
        })

        # 5. X-Frame-Options (Clickjacking protection)
        has_xfo = "X-Frame-Options" in headers or "frame-ancestors" in headers.get("Content-Security-Policy", "")
        results.append({
            "check": "Clickjacking Protection (X-Frame-Options)",
            "status": "PASS" if has_xfo else "FAIL",
            "details": "Frame protection configured" if has_xfo else "Missing X-Frame-Options / frame-ancestors"
        })

        return results, None

    except requests.RequestException as e:
        return None, f"Could not connect to target: {str(e)}"


@app.route("/api/audit-local", methods=["POST"])
def handle_audit():
    data = request.json or {}
    target = data.get("target", "").strip()

    if not target:
        return jsonify({"status": "ERROR", "message": "Please provide a target URL."}), 400

    # Log every search attempt (valid or not) before running the audit.
    log_search(target)

    audit_data, error = audit_security(target)
    if error:
        return jsonify({"status": "ERROR", "message": error}), 400

    return jsonify({
        "status": "SUCCESS",
        "target": target,
        "audit_results": audit_data
    }), 200


@app.route("/admin/logs")
def view_logs():
    """
    Simple protected view of all logged searches.
    Visit: https://your-domain.com/admin/logs?key=YOUR_ADMIN_KEY
    Set ADMIN_KEY as an environment variable on your hosting platform.
    """
    if request.args.get("key") != ADMIN_KEY:
        return jsonify({"status": "ERROR", "message": "Unauthorized."}), 401

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, timestamp, ip_address, target_url, user_agent FROM search_logs ORDER BY id DESC LIMIT 500"
    ).fetchall()
    conn.close()

    return jsonify({
        "status": "SUCCESS",
        "count": len(rows),
        "logs": [dict(row) for row in rows]
    }), 200


@app.route("/")
def serve_frontend():
    return send_from_directory(app.static_folder, "index.html")


if __name__ == "__main__":
  
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)