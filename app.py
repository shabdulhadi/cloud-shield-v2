from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import requests
import socket
import ssl
import ipaddress
import datetime
import time
from urllib.parse import urlparse
import os

app = Flask(__name__, static_folder=".", static_url_path="")
CORS(app)

print("=" * 60)
print("🛡️   C L O U D - S H I E L D :   G L O B A L   A U D I T O R   🛡️")
print("=" * 60)


def normalize_url(target_url):
    """If the user forgot to type http:// or https://, default to https://."""
    target_url = target_url.strip()
    if not target_url:
        return target_url
    if "://" not in target_url:
        target_url = "https://" + target_url
    return target_url


def is_safe_public_url(target_url):
    """
    Validate that the target URL is well-formed, uses http/https,
    and does NOT resolve to a private/internal/loopback address.
    This prevents SSRF (Server-Side Request Forgery) once the tool
    is deployed and accepts URLs from any user on the internet.
    """
    try:
        parsed = urlparse(target_url)
    except Exception:
        return False, "Invalid URL format."

    if parsed.scheme not in ("http", "https"):
        return False, "Only http:// and https:// URLs are allowed."

    hostname = parsed.hostname
    if not hostname:
        return False, "URL must include a valid hostname."

    try:
        resolved_ip = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(resolved_ip)
    except (socket.gaierror, ValueError):
        return False, "Could not resolve hostname. Check the URL and try again."

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    ):
        return False, "Scanning private, internal, or reserved network addresses is not allowed."

    return True, None


def check_ssl_certificate(hostname, port=443):
    """Check TLS certificate validity and days remaining until expiry."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert.get("notAfter")
                expiry_date = datetime.datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry_date - datetime.datetime.utcnow()).days

                if days_left < 0:
                    return {"check": "SSL/TLS Certificate", "status": "FAIL",
                            "details": "Certificate has expired.",
                            "recommendation": "Renew the TLS certificate immediately through your certificate authority or hosting provider."}
                elif days_left < 15:
                    return {"check": "SSL/TLS Certificate", "status": "WARN",
                            "details": f"Certificate expires soon ({days_left} days remaining).",
                            "recommendation": "Schedule certificate renewal now to avoid an unexpected outage."}
                else:
                    return {"check": "SSL/TLS Certificate", "status": "PASS",
                            "details": f"Valid certificate ({days_left} days remaining).",
                            "recommendation": None}
    except Exception as e:
        return {"check": "SSL/TLS Certificate", "status": "FAIL",
                "details": f"Could not verify certificate: {str(e)}",
                "recommendation": "Ensure the site serves a valid, trusted TLS certificate on port 443."}


def check_https_redirect(hostname):
    """Check whether the plain http:// version of the site redirects to https://."""
    try:
        r = requests.get(f"http://{hostname}", timeout=5, allow_redirects=False,
                          headers={"User-Agent": "Cloud-Shield-Auditor"})
        location = r.headers.get("Location", "")
        if r.status_code in (301, 302, 307, 308) and location.startswith("https://"):
            return {"check": "HTTP → HTTPS Redirect", "status": "PASS",
                    "details": "Plain HTTP requests are redirected to HTTPS.",
                    "recommendation": None}
        else:
            return {"check": "HTTP → HTTPS Redirect", "status": "WARN",
                    "details": "HTTP requests are not automatically redirected to HTTPS.",
                    "recommendation": "Configure your server to redirect all HTTP traffic to HTTPS so users are never served an unencrypted page."}
    except requests.RequestException:
        return {"check": "HTTP → HTTPS Redirect", "status": "WARN",
                "details": "Could not test the plain HTTP endpoint (it may not be reachable, which is fine).",
                "recommendation": None}


def audit_security(target_url):
    """Audit defensive OWASP-recommended security headers and TLS config for any public target."""

    safe, error = is_safe_public_url(target_url)
    if not safe:
        return None, error

    parsed = urlparse(target_url)
    hostname = parsed.hostname
    results = []
    start_time = time.time()

    try:
        response = requests.get(
            target_url,
            timeout=6,
            allow_redirects=False,
            headers={"User-Agent": "Cloud-Shield-Auditor"},
        )
        response_time_ms = round((time.time() - start_time) * 1000)
        headers = response.headers

        # 1. Server Banner Disclosure
        server_header = headers.get("Server", "Hidden (Secure)")
        banner_ok = server_header == "Hidden (Secure)" or len(server_header) < 15
        results.append({"check": "Server Banner Disclosure", "status": "PASS" if banner_ok else "WARN",
                         "details": f"Server header value: {server_header}",
                         "recommendation": None if banner_ok else "Suppress or generalize the Server header to avoid revealing software/version details to attackers."})

        # 2. Content-Security-Policy
        has_csp = "Content-Security-Policy" in headers
        results.append({"check": "Content Security Policy (CSP)", "status": "PASS" if has_csp else "FAIL",
                         "details": "CSP Header configured" if has_csp else "Missing CSP Header",
                         "recommendation": None if has_csp else "Add a Content-Security-Policy header to restrict which scripts, styles, and resources the browser may load."})

        # 3. X-Content-Type-Options
        has_nosniff = headers.get("X-Content-Type-Options") == "nosniff"
        results.append({"check": "MIME Sniffing Protection", "status": "PASS" if has_nosniff else "FAIL",
                         "details": "X-Content-Type-Options is set to nosniff" if has_nosniff else "Missing or improper X-Content-Type-Options",
                         "recommendation": None if has_nosniff else "Set 'X-Content-Type-Options: nosniff' to stop browsers from guessing (and misinterpreting) file types."})

        # 4. Strict-Transport-Security (HSTS)
        has_hsts = "Strict-Transport-Security" in headers
        results.append({"check": "HTTP Strict Transport Security (HSTS)", "status": "PASS" if has_hsts else "FAIL",
                         "details": "HSTS Header configured" if has_hsts else "Missing HSTS Header",
                         "recommendation": None if has_hsts else "Add 'Strict-Transport-Security' so browsers always connect over HTTPS, even if a user types http://."})

        # 5. X-Frame-Options (Clickjacking protection)
        has_xfo = "X-Frame-Options" in headers or "frame-ancestors" in headers.get("Content-Security-Policy", "")
        results.append({"check": "Clickjacking Protection (X-Frame-Options)", "status": "PASS" if has_xfo else "FAIL",
                         "details": "Frame protection configured" if has_xfo else "Missing X-Frame-Options / frame-ancestors",
                         "recommendation": None if has_xfo else "Add 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive to prevent clickjacking via iframes."})

        # 6. Referrer-Policy
        has_referrer_policy = "Referrer-Policy" in headers
        results.append({"check": "Referrer Policy", "status": "PASS" if has_referrer_policy else "FAIL",
                         "details": f"Referrer-Policy: {headers.get('Referrer-Policy')}" if has_referrer_policy else "Missing Referrer-Policy Header",
                         "recommendation": None if has_referrer_policy else "Add a 'Referrer-Policy' header (e.g. 'strict-origin-when-cross-origin') to limit what URL data leaks to other sites."})

        # 7. Permissions-Policy
        has_permissions_policy = "Permissions-Policy" in headers
        results.append({"check": "Permissions Policy", "status": "PASS" if has_permissions_policy else "WARN",
                         "details": "Permissions-Policy configured" if has_permissions_policy else "Missing Permissions-Policy Header",
                         "recommendation": None if has_permissions_policy else "Add a 'Permissions-Policy' header to control which browser features (camera, mic, geolocation) the page may use."})

        # 8. Cross-Origin-Opener-Policy
        has_coop = "Cross-Origin-Opener-Policy" in headers
        results.append({"check": "Cross-Origin Opener Policy (COOP)", "status": "PASS" if has_coop else "WARN",
                         "details": "COOP configured" if has_coop else "Missing Cross-Origin-Opener-Policy Header",
                         "recommendation": None if has_coop else "Add 'Cross-Origin-Opener-Policy: same-origin' to isolate your page from malicious cross-origin windows."})

        # 9. CORS Wildcard Check
        cors_header = headers.get("Access-Control-Allow-Origin")
        cors_wildcard = cors_header == "*"
        results.append({"check": "CORS Configuration", "status": "FAIL" if cors_wildcard else "PASS",
                         "details": f"Access-Control-Allow-Origin: {cors_header}" if cors_header else "No wildcard CORS policy detected",
                         "recommendation": "Avoid 'Access-Control-Allow-Origin: *' on endpoints that return sensitive or authenticated data; restrict to known origins instead." if cors_wildcard else None})

        # 10. Cookie Security Flags
        raw_cookie = headers.get("Set-Cookie")
        if not raw_cookie:
            results.append({"check": "Cookie Security Flags", "status": "PASS",
                             "details": "No cookies were set on this request.", "recommendation": None})
        else:
            cookie_lower = raw_cookie.lower()
            missing = []
            if "secure" not in cookie_lower:
                missing.append("Secure")
            if "httponly" not in cookie_lower:
                missing.append("HttpOnly")
            if "samesite" not in cookie_lower:
                missing.append("SameSite")
            if missing:
                results.append({"check": "Cookie Security Flags", "status": "FAIL",
                                 "details": f"Cookie(s) missing flags: {', '.join(missing)}",
                                 "recommendation": "Set 'Secure', 'HttpOnly', and 'SameSite' attributes on all cookies to protect against theft and cross-site attacks."})
            else:
                results.append({"check": "Cookie Security Flags", "status": "PASS",
                                 "details": "All cookies have Secure, HttpOnly, and SameSite flags set.",
                                 "recommendation": None})

        # 11. Response Time (informational)
        results.append({"check": "Response Time", "status": "PASS" if response_time_ms < 1000 else "WARN",
                         "details": f"Server responded in {response_time_ms} ms",
                         "recommendation": "A slow response time can indicate an overloaded or misconfigured server; consider caching or a CDN." if response_time_ms >= 1000 else None})

    except requests.RequestException as e:
        return None, f"Could not connect to target: {str(e)}"

    # 12. SSL/TLS Certificate (only relevant for https targets)
    if parsed.scheme == "https":
        results.append(check_ssl_certificate(hostname))
        results.append(check_https_redirect(hostname))

    return results, None


@app.route("/api/audit-local", methods=["POST"])
def handle_audit():
    data = request.json or {}
    target = normalize_url(data.get("target", ""))

    if not target:
        return jsonify({"status": "ERROR", "message": "Please provide a target URL."}), 400

    audit_data, error = audit_security(target)
    if error:
        return jsonify({"status": "ERROR", "message": error}), 400

    return jsonify({"status": "SUCCESS", "target": target, "audit_results": audit_data}), 200


@app.route("/")
def serve_frontend():
    return send_from_directory(app.static_folder, "index.html")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)