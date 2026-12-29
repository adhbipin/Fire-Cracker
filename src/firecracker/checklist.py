"""23-category (A–W) VAPT checklist model, passive evaluator, and manual-review handoff inventory."""

from __future__ import annotations

from collections import Counter
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse


# Master checklist mirrors Website_Security_Testing_Checklist.pdf (Categories A–W).
# Each tuple: (item_id, item_label, mode)
# mode: "passive" (evaluated automatically from captured evidence),
#       "partial" (passive indicator check + manual review required),
#       "manual"  (requires authorized manual testing, test accounts, or active tooling in Burp),
#       "whitebox" (requires source code, infrastructure, or internal logs).
CHECKLIST_SPEC: list[tuple[str, str, list[tuple[str, str, str]]]] = [
    (
        "A",
        "Authentication Testing (Login & Registration)",
        [
            ("A.01", "Valid credentials", "manual"),
            ("A.02", "Invalid credentials", "manual"),
            ("A.03", "SQL injection in login fields", "manual"),
            ("A.04", "Brute-force protection", "manual"),
            ("A.05", "Account lockout or rate limiting", "manual"),
            ("A.06", "Password strength requirements", "manual"),
            ("A.07", "Password reset functionality", "manual"),
            ("A.08", "Expired reset links", "manual"),
            ("A.09", "Reset token reuse prevention", "manual"),
            ("A.10", "Email verification", "manual"),
            ("A.11", "Duplicate account registration", "manual"),
            ("A.12", "Inactivity session expiration", "manual"),
            ("A.13", "Logout terminates session", "manual"),
            ("A.14", "Protected pages require login", "partial"),
            ("A.15", "Passwords never stored or transmitted in plaintext", "partial"),
        ],
    ),
    (
        "B",
        "Authorization & Access Control",
        [
            ("B.01", "Normal user access to admin pages", "manual"),
            ("B.02", "Unauthorized restricted URL access", "manual"),
            ("B.03", "Role-based access control (RBAC)", "manual"),
            ("B.04", "Modification of another user's profile", "manual"),
            ("B.05", "Access to another user's data by changing IDs", "manual"),
            ("B.06", "Horizontal privilege escalation", "manual"),
            ("B.07", "Vertical privilege escalation", "manual"),
            ("B.08", "Admin-only functionality protection", "manual"),
            ("B.09", "API endpoint authorization", "manual"),
            ("B.10", "Disabled or deleted account access prevention", "manual"),
        ],
    ),
    (
        "C",
        "Input Validation",
        [
            ("C.01", "SQL injection", "manual"),
            ("C.02", "Cross-site scripting (XSS)", "partial"),
            ("C.03", "HTML injection", "partial"),
            ("C.04", "Command injection", "manual"),
            ("C.05", "Server-side template injection (SSTI)", "manual"),
            ("C.06", "Path traversal", "manual"),
            ("C.07", "Input length validation", "manual"),
            ("C.08", "Special characters", "manual"),
            ("C.09", "Unicode validation", "manual"),
            ("C.10", "Null byte handling", "manual"),
            ("C.11", "Form validation bypass", "manual"),
            ("C.12", "Client-side versus server-side validation", "manual"),
        ],
    ),
    (
        "D",
        "Session Management",
        [
            ("D.01", "Secure session cookie configuration", "passive"),
            ("D.02", "HttpOnly attribute", "passive"),
            ("D.03", "Secure attribute", "passive"),
            ("D.04", "SameSite attribute", "passive"),
            ("D.05", "Session fixation protection", "manual"),
            ("D.06", "Session expiration", "manual"),
            ("D.07", "Session invalidation after logout", "manual"),
            ("D.08", "Simultaneous login behavior", "manual"),
            ("D.09", "Token regeneration after login", "manual"),
            ("D.10", "Session invalidation after password changes", "manual"),
        ],
    ),
    (
        "E",
        "API Security",
        [
            ("E.01", "API authentication", "manual"),
            ("E.02", "API authorization", "manual"),
            ("E.03", "API rate limiting", "manual"),
            ("E.04", "API input validation", "manual"),
            ("E.05", "API injection", "manual"),
            ("E.06", "Broken object level authorization (BOLA)", "manual"),
            ("E.07", "Broken function level authorization (BFLA)", "manual"),
            ("E.08", "Sensitive data exposure", "passive"),
            ("E.09", "API token expiration", "partial"),
            ("E.10", "CORS configuration", "passive"),
            ("E.11", "HTTP method restrictions", "partial"),
            ("E.12", "API error handling", "passive"),
            ("E.13", "Mass assignment", "manual"),
        ],
    ),
    (
        "F",
        "Database Security",
        [
            ("F.01", "SQL injection assessment", "manual"),
            ("F.02", "Database access permissions", "whitebox"),
            ("F.03", "Sensitive information encryption", "whitebox"),
            ("F.04", "Secure password hashing", "whitebox"),
            ("F.05", "Database error exposure", "passive"),
            ("F.06", "Credentials exposed in source code", "whitebox"),
            ("F.07", "Backup security", "whitebox"),
            ("F.08", "Restricted database access", "whitebox"),
            ("F.09", "Unnecessary privileges", "whitebox"),
            ("F.10", "Sensitive information in logs", "whitebox"),
        ],
    ),
    (
        "G",
        "File Upload & Download",
        [
            ("G.01", "File extension validation", "manual"),
            ("G.02", "MIME type validation", "manual"),
            ("G.03", "File size restrictions", "manual"),
            ("G.04", "Executable file rejection where appropriate", "manual"),
            ("G.05", "Uploaded files cannot execute as server code", "manual"),
            ("G.06", "Upload authorization", "manual"),
            ("G.07", "Download authorization", "manual"),
            ("G.08", "Unauthorized file access", "manual"),
            ("G.09", "Secure file storage", "whitebox"),
            ("G.10", "Malicious file handling in controlled environment", "manual"),
        ],
    ),
    (
        "H",
        "HTTPS & SSL/TLS",
        [
            ("H.01", "HTTPS enabled", "passive"),
            ("H.02", "HTTP redirects to HTTPS", "passive"),
            ("H.03", "Certificate validity", "passive"),
            ("H.04", "Certificate expiration", "passive"),
            ("H.05", "Hostname match", "passive"),
            ("H.06", "Outdated TLS versions", "passive"),
            ("H.07", "Insecure cipher suites disabled", "partial"),
            ("H.08", "HSTS configuration", "passive"),
            ("H.09", "Mixed content", "passive"),
            ("H.10", "Sensitive information not transmitted over HTTP", "passive"),
        ],
    ),
    (
        "I",
        "Security Headers",
        [
            ("I.01", "Content-Security-Policy (CSP)", "passive"),
            ("I.02", "Strict-Transport-Security (HSTS)", "passive"),
            ("I.03", "X-Content-Type-Options", "passive"),
            ("I.04", "X-Frame-Options or CSP frame-ancestors", "passive"),
            ("I.05", "Referrer-Policy", "passive"),
            ("I.06", "Permissions-Policy", "passive"),
            ("I.07", "Cache-Control for sensitive pages", "passive"),
            ("I.08", "Restrictive CORS policies", "passive"),
        ],
    ),
    (
        "J",
        "Business Logic",
        [
            ("J.01", "Price manipulation", "manual"),
            ("J.02", "Unauthorized discounts", "manual"),
            ("J.03", "Payment amount manipulation", "manual"),
            ("J.04", "Coupon reuse restrictions", "manual"),
            ("J.05", "Duplicate transactions", "manual"),
            ("J.06", "Unauthorized order modification", "manual"),
            ("J.07", "Workflow bypass", "manual"),
            ("J.08", "Payment status manipulation", "manual"),
            ("J.09", "Account balance manipulation", "manual"),
            ("J.10", "Transaction ownership validation", "manual"),
        ],
    ),
    (
        "K",
        "Payment Security",
        [
            ("K.01", "Payment gateway integration", "manual"),
            ("K.02", "Payment callbacks and webhooks", "manual"),
            ("K.03", "Duplicate payment prevention", "manual"),
            ("K.04", "Server-side payment status verification", "manual"),
            ("K.05", "Unnecessary card data storage", "whitebox"),
            ("K.06", "Transaction authorization", "manual"),
            ("K.07", "Payment failure handling", "manual"),
            ("K.08", "Refund authorization", "manual"),
            ("K.09", "Secure payment data transmission", "partial"),
            ("K.10", "Applicable PCI DSS requirements", "whitebox"),
        ],
    ),
    (
        "L",
        "Server & Infrastructure",
        [
            ("L.01", "Open port exposure", "whitebox"),
            ("L.02", "Server version disclosure", "passive"),
            ("L.03", "Directory listing", "passive"),
            ("L.04", "Default credentials", "manual"),
            ("L.05", "Unnecessary services", "whitebox"),
            ("L.06", "Server configuration", "partial"),
            ("L.07", "Firewall configuration", "whitebox"),
            ("L.08", "DNS security", "whitebox"),
            ("L.09", "Subdomain takeover", "whitebox"),
            ("L.10", "Cloud storage permissions", "whitebox"),
            ("L.11", "Backup exposure", "partial"),
            ("L.12", "Web server software vulnerabilities", "partial"),
        ],
    ),
    (
        "M",
        "Error Handling & Information Disclosure",
        [
            ("M.01", "Stack trace exposure", "passive"),
            ("M.02", "Database error exposure", "passive"),
            ("M.03", "Sensitive error messages", "passive"),
            ("M.04", "Custom 404 pages", "manual"),
            ("M.05", "Custom 500 pages", "manual"),
            ("M.06", "Production debug mode disabled", "passive"),
            ("M.07", "Exposed configuration files", "partial"),
            ("M.08", "Sensitive information in browser responses", "passive"),
        ],
    ),
    (
        "N",
        "CSRF & Browser Security",
        [
            ("N.01", "Cross-site request forgery (CSRF)", "partial"),
            ("N.02", "Clickjacking protection", "passive"),
            ("N.03", "CORS", "passive"),
            ("N.04", "Cross-origin isolation policy", "passive"),
            ("N.05", "Browser storage security", "passive"),
            ("N.06", "Sensitive data in local storage", "passive"),
            ("N.07", "Secure authentication token handling", "partial"),
            ("N.08", "Open redirects", "partial"),
            ("N.09", "CSP effectiveness", "passive"),
        ],
    ),
    (
        "O",
        "Dependency & Third-Party Security",
        [
            ("O.01", "Outdated JavaScript libraries", "partial"),
            ("O.02", "Outdated backend packages", "whitebox"),
            ("O.03", "Known dependency vulnerabilities", "whitebox"),
            ("O.04", "Vulnerable CMS plugins", "whitebox"),
            ("O.05", "Third-party API security", "manual"),
            ("O.06", "Third-party script trustworthiness", "passive"),
            ("O.07", "Exposed API keys", "passive"),
            ("O.08", "Software supply-chain risks", "whitebox"),
            ("O.09", "Regular dependency updates", "whitebox"),
        ],
    ),
    (
        "P",
        "Advanced Vulnerability Testing",
        [
            ("P.01", "Server-side request forgery (SSRF)", "manual"),
            ("P.02", "XML external entity injection (XXE)", "manual"),
            ("P.03", "Insecure deserialization", "manual"),
            ("P.04", "HTTP request smuggling", "manual"),
            ("P.05", "HTTP response splitting", "manual"),
            ("P.06", "Web cache poisoning", "manual"),
            ("P.07", "Web cache deception", "manual"),
            ("P.08", "Host header injection", "manual"),
            ("P.09", "Prototype pollution", "manual"),
            ("P.10", "LDAP injection", "manual"),
            ("P.11", "NoSQL injection", "manual"),
            ("P.12", "Race conditions", "manual"),
            ("P.13", "HTTP parameter pollution", "manual"),
            ("P.14", "Regular expression denial of service (ReDoS)", "manual"),
            ("P.15", "DOM-based vulnerabilities", "partial"),
            ("P.16", "WebSocket security", "partial"),
        ],
    ),
    (
        "Q",
        "Reconnaissance & Attack Surface",
        [
            ("Q.01", "Subdomain enumeration", "whitebox"),
            ("Q.02", "DNS record analysis", "whitebox"),
            ("Q.03", "Technology stack identification", "passive"),
            ("Q.04", "Public API discovery", "passive"),
            ("Q.05", "Hidden endpoint discovery", "partial"),
            ("Q.06", "Exposed development environments", "partial"),
            ("Q.07", "Exposed staging environments", "partial"),
            ("Q.08", "Exposed Git repositories", "partial"),
            ("Q.09", "Exposed environment files", "partial"),
            ("Q.10", "Exposed source maps", "passive"),
            ("Q.11", "Public backup files", "partial"),
            ("Q.12", "Deprecated endpoints", "manual"),
            ("Q.13", "Exposed administrative interfaces", "partial"),
            ("Q.14", "Publicly leaked credentials assessment", "whitebox"),
        ],
    ),
    (
        "R",
        "OAuth, JWT & Modern Authentication",
        [
            ("R.01", "JWT signature validation", "manual"),
            ("R.02", "JWT expiration", "partial"),
            ("R.03", "JWT issuer and audience", "partial"),
            ("R.04", "JWT revocation", "manual"),
            ("R.05", "OAuth misconfiguration", "partial"),
            ("R.06", "OAuth redirect URI validation", "partial"),
            ("R.07", "OAuth state validation", "partial"),
            ("R.08", "OpenID Connect security", "manual"),
            ("R.09", "MFA bypass testing", "manual"),
            ("R.10", "OTP expiration", "manual"),
            ("R.11", "OTP reuse prevention", "manual"),
            ("R.12", "OTP rate limiting", "manual"),
            ("R.13", "Account recovery", "manual"),
            ("R.14", "Single sign-on", "manual"),
            ("R.15", "Passkey implementation", "manual"),
        ],
    ),
    (
        "S",
        "Cloud & Deployment",
        [
            ("S.01", "Cloud storage permissions", "whitebox"),
            ("S.02", "Cloud IAM permissions", "whitebox"),
            ("S.03", "Container security", "whitebox"),
            ("S.04", "Docker configuration", "whitebox"),
            ("S.05", "Kubernetes security if applicable", "whitebox"),
            ("S.06", "CI/CD pipeline security", "whitebox"),
            ("S.07", "Deployment secret management", "whitebox"),
            ("S.08", "Production and development isolation", "whitebox"),
            ("S.09", "Serverless function security", "whitebox"),
            ("S.10", "Cloud metadata service protection", "whitebox"),
            ("S.11", "CDN configuration", "partial"),
            ("S.12", "Infrastructure-as-code security", "whitebox"),
        ],
    ),
    (
        "T",
        "Cryptography & Data Protection",
        [
            ("T.01", "Weak encryption algorithms", "whitebox"),
            ("T.02", "Weak random number generation", "whitebox"),
            ("T.03", "Hardcoded encryption keys", "whitebox"),
            ("T.04", "Encryption key management", "whitebox"),
            ("T.05", "Password hashing algorithms", "whitebox"),
            ("T.06", "Password salts", "whitebox"),
            ("T.07", "Encryption at rest", "whitebox"),
            ("T.08", "Encryption in transit", "passive"),
            ("T.09", "Personal information exposure", "partial"),
            ("T.10", "Data deletion security", "manual"),
            ("T.11", "Backup encryption", "whitebox"),
            ("T.12", "Token entropy", "partial"),
        ],
    ),
    (
        "U",
        "Logging, Monitoring & Incident Response",
        [
            ("U.01", "Failed login logging", "whitebox"),
            ("U.02", "Suspicious activity detection", "whitebox"),
            ("U.03", "Administrative activity logging", "whitebox"),
            ("U.04", "Security event alerting", "whitebox"),
            ("U.05", "Log tampering protection", "whitebox"),
            ("U.06", "Sensitive data masking", "whitebox"),
            ("U.07", "Incident response procedures", "whitebox"),
            ("U.08", "Unauthorized access detection", "whitebox"),
            ("U.09", "Audit trail integrity", "whitebox"),
            ("U.10", "Monitoring effectiveness", "whitebox"),
        ],
    ),
    (
        "V",
        "Availability & Resource Abuse",
        [
            ("V.01", "Application-level denial-of-service protection", "manual"),
            ("V.02", "API resource consumption limits", "manual"),
            ("V.03", "Large request handling", "manual"),
            ("V.04", "Resource exhaustion protection", "manual"),
            ("V.05", "Expensive database query protection", "whitebox"),
            ("V.06", "Account creation abuse", "manual"),
            ("V.07", "Email and SMS abuse", "manual"),
            ("V.08", "GraphQL query complexity limits", "manual"),
            ("V.09", "File processing resource limits", "manual"),
            ("V.10", "Backup restoration and disaster recovery", "whitebox"),
        ],
    ),
    (
        "W",
        "Source Code Security Review",
        [
            ("W.01", "Hardcoded credentials", "whitebox"),
            ("W.02", "Hardcoded API keys", "whitebox"),
            ("W.03", "Insecure functions", "whitebox"),
            ("W.04", "Missing authorization checks", "whitebox"),
            ("W.05", "Insecure database queries", "whitebox"),
            ("W.06", "Production debugging code", "whitebox"),
            ("W.07", "Insecure exception handling", "whitebox"),
            ("W.08", "Secret management", "whitebox"),
            ("W.09", "Unsafe dependency usage", "whitebox"),
            ("W.10", "Insecure default configurations", "whitebox"),
            ("W.11", "Missing server-side validation", "whitebox"),
            ("W.12", "Static application security testing (SAST)", "whitebox"),
        ],
    ),
]


# Maps passive finding titles/categories to checklist item IDs that fail when observed.
def _matching_findings(findings: list[dict[str, Any]], *, categories: set[str] = (), keywords: tuple[str, ...] = ()) -> list[str]:
    ids: list[str] = []
    for f in findings:
        cat = str(f.get("category") or "").lower()
        title = str(f.get("title") or "").lower()
        cat_ok = (not categories) or (cat in categories)
        kw_ok = (not keywords) or any(k.lower() in title for k in keywords)
        if cat_ok and kw_ok:
            ids.append(str(f["id"]))
    return ids


def build_manual_handoff_inventory(
    pages: list[dict[str, Any]],
    txs: list[dict[str, Any]],
) -> dict[str, Any]:
    """Collects non-payload attack-surface inventory for human verification inside Burp Suite."""
    api_endpoints: set[str] = set()
    query_params: dict[str, set[str]] = {}
    forms: list[dict[str, Any]] = []
    file_uploads: list[dict[str, Any]] = []
    auth_pages: set[str] = set()
    admin_paths: set[str] = set()
    payment_paths: set[str] = set()
    ws_urls: set[str] = set()

    for tx in txs:
        url = str(tx.get("url") or "")
        ctype = str(tx.get("content_type") or "").lower()
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.scheme else url
        lower_path = parsed.path.lower()
        if "json" in ctype or "/api/" in lower_path or lower_path.startswith("/api") or "graphql" in lower_path:
            api_endpoints.add(f"{tx.get('method', 'GET')} {base}")
        if any(k in lower_path for k in ("login", "signin", "signup", "register", "auth", "oauth", "reset", "password")):
            auth_pages.add(base)
        if any(k in lower_path for k in ("admin", "dashboard", "manage", "console")):
            admin_paths.add(base)
        if any(k in lower_path for k in ("pay", "checkout", "billing", "order", "invoice", "cart", "coupon")):
            payment_paths.add(base)
        if parsed.scheme in ("ws", "wss"):
            ws_urls.add(url)
        if parsed.query:
            params = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
            if params:
                query_params.setdefault(base, set()).update(params)

    for page in pages:
        purl = str(page.get("url") or "")
        lower_path = urlparse(purl).path.lower()
        if any(k in lower_path for k in ("login", "signin", "signup", "register", "auth", "reset", "password")):
            auth_pages.add(purl)
        if any(k in lower_path for k in ("admin", "dashboard", "manage", "console")):
            admin_paths.add(purl)
        if any(k in lower_path for k in ("pay", "checkout", "billing", "order", "invoice", "cart", "coupon")):
            payment_paths.add(purl)
        for form in page.get("forms") or []:
            inputs = form.get("inputs") or []
            entry = {
                "page_url": purl,
                "method": str(form.get("method") or "GET").upper(),
                "action": str(form.get("action") or purl),
                "fields": [str(i.get("name") or i.get("id") or i.get("type") or "") for i in inputs],
            }
            forms.append(entry)
            if any(str(i.get("type") or "").lower() == "file" for i in inputs):
                file_uploads.append(entry)

    return {
        "api_endpoints": sorted(api_endpoints)[:40],
        "query_parameters": {k: sorted(v) for k, v in sorted(query_params.items())[:30]},
        "forms": forms[:30],
        "file_uploads": file_uploads[:20],
        "auth_pages": sorted(auth_pages)[:20],
        "admin_paths": sorted(admin_paths)[:20],
        "payment_paths": sorted(payment_paths)[:20],
        "websockets": sorted(ws_urls)[:20],
    }


def evaluate_checklist(
    *,
    pages: list[dict[str, Any]],
    txs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    tls_info: Optional[dict[str, Any]],
    recon_info: Optional[dict[str, Any]] = None,
    whitebox_result: Optional[dict[str, Any]] = None,
    overrides: Optional[dict[str, dict[str, str]]] = None,
) -> dict[str, Any]:
    """Evaluates all 23 VAPT categories from passive, TLS, recon, local white-box, and manual overrides."""
    from firecracker.recon import extract_passive_js_hints

    wb_evals = (whitebox_result or {}).get("item_evaluations") or {}
    manual_overrides = overrides or {}

    has_txs = len(txs) > 0
    has_cookies = any("set-cookie:" in str(t.get("response_redacted") or "").lower() for t in txs)
    inventory = build_manual_handoff_inventory(pages, txs)
    js_hints = extract_passive_js_hints(txs)
    if js_hints["js_apis"]:
        combined = sorted(set(inventory["api_endpoints"]) | set(js_hints["js_apis"]))
        inventory["api_endpoints"] = combined[:50]
    if recon_info and recon_info.get("robots_disallowed"):
        inventory["robots_disallowed"] = recon_info["robots_disallowed"]
    if js_hints["js_tech"]:
        inventory["detected_tech"] = js_hints["js_tech"]
    if recon_info and recon_info.get("dns_ips"):
        inventory["dns_ips"] = recon_info["dns_ips"]

    def item_status(item_id: str, mode: str) -> tuple[str, str, list[str]]:
        # Returns (status, note, finding_ids)
        # Statuses match PDF page 9: Pass | Fail | Not tested | N/A

        # Category H: TLS / HTTPS
        if item_id == "H.01":
            if tls_info is None:
                return "Not tested", "Direct TLS inspection did not run.", []
            return ("Pass", "Target served over HTTPS.", []) if tls_info.get("is_https") else (
                "Fail", "Target URL uses plaintext HTTP.", []
            )
        if item_id == "H.02":
            if not tls_info or tls_info.get("http_redirects_to_https") is None:
                return "Not tested", "HTTP port 80 redirect check unavailable.", []
            return (
                ("Pass", f"HTTP redirects to HTTPS ({tls_info.get('http_redirect_location')}).", [])
                if tls_info["http_redirects_to_https"]
                else ("Fail", "HTTP did not redirect to HTTPS.", [])
            )
        if item_id == "H.03":
            if not tls_info or tls_info.get("cert_valid") is None:
                return "Not tested", "TLS certificate not inspected.", []
            return ("Pass", "TLS certificate chain verified.", []) if tls_info["cert_valid"] else (
                "Fail", f"TLS certificate error: {tls_info.get('cert_error')}", []
            )
        if item_id == "H.04":
            days = tls_info.get("days_until_expiry") if tls_info else None
            if days is None:
                return "Not tested", "Certificate expiry unavailable.", []
            if days <= 0:
                return "Fail", f"Certificate expired ({days} days).", []
            if days < 14:
                return "Fail", f"Certificate expires soon ({days} days).", []
            return "Pass", f"Valid for {days} more day(s) ({tls_info.get('cert_not_after')}).", []
        if item_id == "H.05":
            hm = tls_info.get("hostname_match") if tls_info else None
            if hm is None:
                return "Not tested", "Hostname check unavailable.", []
            return ("Pass", "Certificate matches hostname.", []) if hm else ("Fail", "Hostname mismatch.", [])
        if item_id == "H.06":
            if not tls_info or not tls_info.get("is_https") or not tls_info.get("negotiated_protocol"):
                return "Not tested", "TLS handshake did not complete.", []
            outdated = tls_info.get("outdated_protocols_accepted") or []
            if outdated:
                return "Fail", f"Accepted outdated protocol(s): {', '.join(outdated)}.", []
            return "Pass", f"Negotiated {tls_info.get('negotiated_protocol')}; TLS 1.0/1.1 not accepted.", []
        if item_id == "H.07":
            weak = tls_info.get("testssl_weak_ciphers") if tls_info else None
            if weak is not None:
                if weak:
                    return "Fail", f"testssl.sh reported weak cipher item(s): {', '.join(weak[:3])}.", []
                return "Pass", "testssl.sh reported no weak/medium cipher issues.", []
            if tls_info and tls_info.get("negotiated_cipher"):
                return "Not tested", f"Negotiated {tls_info['negotiated_cipher']}; install `testssl` (`brew install testssl`) for full cipher enumeration.", []
            return "Not tested", "Install `testssl` (`brew install testssl`) for full cipher suite enumeration.", []
        if item_id in ("H.08", "I.02"):
            fids = _matching_findings(findings, keywords=("hsts", "strict-transport-security"))
            if fids:
                return "Fail", "HSTS missing or weak.", fids
            if not has_txs:
                return "Not tested", "No captured HTTP responses (enable Burp).", []
            return "Pass", "HSTS observed on HTTPS HTML responses.", []
        if item_id == "H.09":
            fids = _matching_findings(findings, keywords=("mixed content",))
            if fids:
                return "Fail", "Plaintext http:// subresources referenced on HTTPS.", fids
            return ("Pass", "No mixed-content references detected passively.", []) if has_txs else ("Not tested", "No HTTP responses captured.", [])
        if item_id in ("H.10", "A.15", "T.08"):
            fids = _matching_findings(findings, keywords=("plaintext http", "sensitive parameter"))
            if fids:
                return "Fail", "Sensitive data or form action observed over plaintext HTTP/query.", fids
            if tls_info and not tls_info.get("is_https"):
                return "Fail", "Primary target URL is plaintext HTTP.", []
            return ("Pass", "No plaintext HTTP credential/form transmission detected passively.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])

        # Category I: Security headers
        header_map = {
            "I.01": ("content-security-policy",),
            "I.03": ("x-content-type-options",),
            "I.04": ("clickjacking", "x-frame-options"),
            "I.05": ("referrer-policy",),
            "I.06": ("permissions-policy",),
            "I.07": ("cache-control",),
            "I.08": ("cors",),
            "N.02": ("clickjacking", "x-frame-options"),
            "N.03": ("cors",),
            "N.04": ("cross-origin",),
            "N.09": ("weak content-security-policy", "missing content-security-policy"),
        }
        if item_id in header_map:
            fids = _matching_findings(findings, keywords=header_map[item_id])
            if fids:
                return "Fail", "Passive header check reported an issue.", fids
            if not has_txs:
                return "Not tested", "No HTTP responses captured (run with Burp enabled).", []
            return "Pass", "No issue detected in captured HTML/API responses.", []

        # Category D: Session cookies
        if item_id in ("D.01", "D.02", "D.03", "D.04"):
            kw = {
                "D.01": ("cookie",),
                "D.02": ("httponly",),
                "D.03": ("secure",),
                "D.04": ("samesite",),
            }[item_id]
            fids = [
                f["id"]
                for f in findings
                if f.get("category") == "session-management"
                and any(k in str(f.get("title", "")).lower() for k in kw)
            ]
            if fids:
                return "Fail", "Cookie attribute issue observed.", fids
            if not has_txs:
                return "Not tested", "No HTTP responses captured.", []
            if not has_cookies:
                return "N/A", "No Set-Cookie headers observed during unauthenticated passive crawl.", []
            return "Pass", "Observed cookies include this attribute.", []

        # Category E: API passive checks
        if item_id == "E.08":
            fids = _matching_findings(findings, categories={"sensitive-data-exposure", "secret-exposure"})
            if fids:
                return "Fail", "Sensitive data or key pattern observed.", fids
            return ("Pass", "No sensitive exposure patterns observed passively.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])
        if item_id == "E.10":
            fids = _matching_findings(findings, categories={"cors"})
            if fids:
                return "Fail", "Permissive CORS configuration observed.", fids
            return ("Pass", "No permissive CORS headers observed.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])
        if item_id == "E.12":
            fids = _matching_findings(findings, categories={"error-handling"})
            if fids:
                return "Fail", "Verbose error details observed.", fids
            return ("Pass", "No verbose error traces observed passively.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])

        # Category F/L/M: Error handling & disclosure
        if item_id == "L.02":
            fids = _matching_findings(findings, keywords=("version disclosure",))
            return ("Fail", "Server/framework version header exposed.", fids) if fids else (
                ("Pass", "No version headers exposed.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])
            )
        if item_id == "L.03":
            fids = _matching_findings(findings, keywords=("directory listing",))
            return ("Fail", "Directory listing indicator observed.", fids) if fids else (
                ("Pass", "No directory listing observed in crawled pages.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])
            )
        if item_id in ("M.01", "M.02", "F.05"):
            kws = ("sql", "database") if item_id in ("M.02", "F.05") else ("stack trace", "error")
            fids = _matching_findings(findings, categories={"error-handling"}, keywords=kws)
            if fids:
                return "Fail", "Verbose error/stack trace observed.", fids
            return ("Pass", "No error trace observed in captured responses.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])
        if item_id in ("M.03", "M.06", "M.08"):
            fids = _matching_findings(findings, categories={"error-handling", "information-disclosure"})
            if fids:
                return "Fail", "Disclosure/debug indicator observed.", fids
            return ("Pass", "No obvious debug/disclosure indicator found passively.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])

        # Category N: Browser storage, CSRF, Open redirects
        if item_id == "N.01":
            fids = _matching_findings(findings, categories={"csrf"})
            if fids:
                return "Fail", "POST form lacks apparent anti-CSRF token (verify SameSite/Origin checks manually).", fids
            if not inventory["forms"]:
                return "N/A", "No POST forms observed during crawl.", []
            return "Not tested", "Forms observed; confirm anti-CSRF validation manually in Burp.", []
        if item_id in ("N.05", "N.06"):
            fids = _matching_findings(findings, keywords=("localstorage", "sessionstorage"))
            if fids:
                return "Fail", "Auth/token-like keys observed in browser storage.", fids
            return "Pass", "No token-like keys observed in browser storage.", []
        if item_id == "N.08":
            fids = _matching_findings(findings, categories={"open-redirect"})
            if fids:
                return "Fail", "Redirect parameter carried an absolute URL (confirm validation manually).", fids
            return "Not tested", "Verify redirect parameters manually if present.", []

        # Category O: Third-party scripts / secrets
        if item_id == "O.06":
            fids = _matching_findings(findings, keywords=("subresource integrity", "sri"))
            if fids:
                return "Fail", "External script(s) loaded without SRI `integrity` attribute.", fids
            return ("Pass", "No external scripts missing SRI detected.", []) if pages else ("Not tested", "No pages visited.", [])
        if item_id == "O.07":
            fids = _matching_findings(findings, categories={"secret-exposure"})
            if fids:
                return "Fail", "Potential exposed key/secret pattern detected (redacted).", fids
            return ("Pass", "No key patterns detected in captured responses.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])
        if item_id == "O.01":
            fids = _matching_findings(findings, keywords=("outdated javascript", "jquery", "library"))
            if fids:
                return "Fail", "Potentially outdated JS library version string observed.", fids
            return "Not tested", "Full dependency audit requires SCA tooling (npm audit / Trivy / source).", []

        if item_id == "E.11":
            fids = _matching_findings(findings, categories={"http-methods"})
            if fids:
                return "Fail", "OPTIONS advertised potentially unnecessary HTTP methods.", fids
            if recon_info and recon_info.get("options_allow"):
                return "Pass", f"OPTIONS Allow header: {', '.join(recon_info['options_allow'])}.", []
            return "Not tested", "No OPTIONS Allow header returned; verify method restrictions manually per endpoint.", []
        if item_id == "M.04":
            if not recon_info or recon_info.get("custom_404_status") is None:
                return "Not tested", "Custom 404 probe did not run.", []
            if recon_info.get("custom_404_has_default_banner"):
                fids = _matching_findings(findings, keywords=("404",))
                return "Fail", "Default server/framework error page exposed on 404.", fids
            return "Pass", f"Benign 404 probe returned HTTP {recon_info['custom_404_status']} without default server banner.", []
        if item_id == "Q.02":
            if recon_info and recon_info.get("dns_ips"):
                return "Pass", f"Resolved DNS address(es): {', '.join(recon_info['dns_ips'][:6])}.", []
            return "Not tested", "DNS record inspection unavailable.", []
        if item_id == "Q.03":
            fids = _matching_findings(findings, keywords=("version disclosure",))
            tech = ", ".join(js_hints["js_tech"]) if js_hints["js_tech"] else "headers/HTML"
            return "Pass", f"Passive tech fingerprinting collected ({tech}).", fids
        if item_id == "Q.04":
            count = len(inventory["api_endpoints"])
            note = f"Discovered {count} API/service reference(s) passively (HTTP + JS)."
            return ("Pass" if count > 0 else "Not tested"), note, []
        if item_id == "Q.10":
            fids = _matching_findings(findings, keywords=("source map",))
            if fids:
                return "Fail", "Source map reference exposed in response/headers.", fids
            return ("Pass", "No source map references observed passively.", []) if has_txs else ("Not tested", "No HTTP traffic captured.", [])
        if item_id == "S.11":
            cdn_signals = []
            for tx in txs[:25]:
                resp_l = str(tx.get("response_redacted") or "")[:1200].lower()
                for hdr in ("x-vercel-id:", "x-vercel-cache:", "cf-ray:", "x-amz-cf-id:", "x-cache:", "fastly-restarts:"):
                    if hdr in resp_l:
                        label = hdr.rstrip(":")
                        if label not in cdn_signals:
                            cdn_signals.append(label)
            if cdn_signals:
                h_fails = _matching_findings(findings, categories={"security-headers"})
                if h_fails:
                    return "Fail", f"CDN detected ({', '.join(cdn_signals)}), but security header gaps remain at the edge.", h_fails
                return "Pass", f"CDN detected ({', '.join(cdn_signals)}) with expected passive edge headers present.", []
            return "Not tested", "No CDN response headers observed; confirm CDN config manually.", []
        if item_id == "L.06":
            if not has_txs:
                return "Not tested", "No HTTP responses captured.", []
            cfg_fails = _matching_findings(findings, categories={"security-headers", "server-configuration", "http-methods"})
            if cfg_fails:
                return "Fail", "Passive HTTP/server configuration gaps observed (headers, methods, or directory listing).", cfg_fails
            return "Pass", "No passive server header/method/directory misconfigurations observed.", []
        if item_id == "Q.13":
            if inventory["admin_paths"]:
                return "Not tested", f"Admin-like path(s) observed ({len(inventory['admin_paths'])}); confirm authorization manually.", []
            return "Not tested", "No admin-like paths observed during passive crawl.", []

        # Category R: JWT / OAuth passive checks
        if item_id in ("R.02", "R.03"):
            fids = _matching_findings(findings, keywords=("jwt",))
            if fids:
                return "Fail", "Passive JWT claim/header issue detected.", fids
            return "Not tested", "No JWT tokens observed passively; requires authenticated session.", []
        if item_id in ("R.05", "R.06", "R.07"):
            fids = _matching_findings(findings, keywords=("oauth",))
            if fids:
                return "Fail", "Passive OAuth parameter concern detected.", fids
            return "Not tested", "No OAuth flows observed passively.", []

        # Category C: Reflection hints (passive only)
        if item_id in ("C.02", "C.03"):
            fids = _matching_findings(findings, categories={"input-reflection"})
            if fids:
                return "Not tested", "Parameter reflection noted passively; verify context encoding manually in Burp Repeater.", fids
            return "Not tested", "Requires manual authorized validation in Burp Suite (no automated payloads sent).", []

        # Category G: File upload discovery
        if item_id in ("G.01", "G.02", "G.03", "G.04", "G.05", "G.06", "G.07", "G.08", "G.10"):
            if inventory["file_uploads"]:
                return "Not tested", f"Detected {len(inventory['file_uploads'])} file upload form(s); validate manually in controlled environment.", []
            return "N/A", "No file upload forms observed during crawl.", []

        # Category K: Payment applicability
        if item_id in ("K.01", "K.02", "K.03", "K.04", "K.06", "K.07", "K.08", "K.09"):
            if not inventory["payment_paths"]:
                return "N/A", "No payment/checkout paths observed during crawl.", []
            return "Not tested", f"Payment-like path(s) seen ({len(inventory['payment_paths'])}); manual review required.", []

        # Category P.16: WebSockets
        if item_id == "P.16":
            if not inventory["websockets"]:
                return "N/A", "No WebSocket URLs observed during passive crawl.", []
            fids = _matching_findings(findings, keywords=("websocket",))
            if fids:
                return "Fail", "Unencrypted ws:// reference observed.", fids
            return "Not tested", "WebSocket endpoint(s) observed; review auth/origin checks manually.", []

        if mode == "whitebox":
            return "Not tested", "Requires source code, infrastructure, or internal configuration access.", []
        return "Not tested", "Requires manual authorized verification (e.g. Burp Suite / test accounts); no automated active exploitation performed.", []

    categories_out: list[dict[str, Any]] = []
    totals: Counter[str] = Counter()
    not_tested_modes: Counter[str] = Counter()

    for code, name, items in CHECKLIST_SPEC:
        evaluated_items = []
        cat_counts: Counter[str] = Counter()
        for item_id, label, mode in items:
            status, note, fids = item_status(item_id, mode)
            source = "passive" if status != "Not tested" else "untested"
            wb_hit = wb_evals.get(item_id)
            if wb_hit and (status == "Not tested" or mode == "whitebox"):
                status = str(wb_hit.get("status") or status)
                note = str(wb_hit.get("note") or note)
                source = "whitebox"
            ov = manual_overrides.get(item_id)
            if ov:
                status = str(ov.get("status") or status)
                if ov.get("note"):
                    note = str(ov["note"])
                elif not note:
                    note = "Manually recorded by tester."
                source = "manual"
            cat_counts[status] += 1
            totals[status] += 1
            if status == "Not tested":
                not_tested_modes[mode] += 1
            evaluated_items.append(
                {
                    "id": item_id,
                    "label": label,
                    "mode": mode,
                    "status": status,
                    "note": note,
                    "source": source,
                    "finding_ids": fids,
                }
            )
        categories_out.append(
            {
                "code": code,
                "name": name,
                "counts": dict(cat_counts),
                "items": evaluated_items,
            }
        )

    return {
        "total_categories": len(categories_out),
        "total_items": sum(totals.values()),
        "totals": dict(totals),
        "not_tested_breakdown": dict(not_tested_modes),
        "categories": categories_out,
        "manual_handoff_inventory": inventory,
    }
