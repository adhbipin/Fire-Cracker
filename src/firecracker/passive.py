"""Deterministic passive web security analyzer over captured HTTP transactions & forms."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse


@dataclass
class PassiveFinding:
    fingerprint: str
    title: str
    severity: str
    confidence: str
    category: str
    cwe: str
    cvss_estimate: str
    endpoint: str
    method: str
    description: str
    impact: str
    reproduction_steps: list[str]
    remediation: str
    evidence_tx_ids: list[int] = field(default_factory=list)
    evidence_screenshots: list[str] = field(default_factory=list)
    evidence_excerpt: str = ""
    raw_metadata: dict[str, Any] = field(default_factory=dict)


def _fp(category: str, key: str) -> str:
    return hashlib.sha256(f"{category}|{key}".encode("utf-8")).hexdigest()[:20]


def split_http_message(raw: str) -> tuple[str, dict[str, str], list[tuple[str, str]], str]:
    """Splits raw HTTP message into (start_line, lower_headers_last, all_headers, body)."""
    if not raw:
        return "", {}, [], ""
    normalized = raw.replace("\r\n", "\n")
    if "\n\n" in normalized:
        head, body = normalized.split("\n\n", 1)
    else:
        head, body = normalized, ""
    lines = head.split("\n")
    start_line = lines[0].strip() if lines else ""
    headers_list: list[tuple[str, str]] = []
    headers_map: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        lk = k.strip().lower()
        val = v.strip()
        headers_list.append((lk, val))
        headers_map[lk] = val
    return start_line, headers_map, headers_list, body


VERBOSE_ERROR_PATTERNS = [
    (r"Traceback \(most recent call last\):", "Python stack trace exposed"),
    (r"at\s+[A-Za-z0-9_.$]+\([A-Za-z0-9_./]+\.java:\d+\)", "Java stack trace exposed"),
    (r"SQLSTATE\[[0-9A-Z]+\]|You have an error in your SQL syntax|ORA-\d{5}|pg_query\(\)", "SQL database error exposed"),
    (r"Warning:\s+[a-z_]+\(\)|Fatal error:.*\.php on line \d+", "PHP error details exposed"),
    (r"System\.[A-Za-z0-9_.]*Exception:|Server Error in '/' Application", ".NET stack trace/error exposed"),
    (r"ReferenceError:|TypeError:.*at\s+/.*:\d+:\d+", "Node.js/JS stack trace exposed"),
]

SENSITIVE_QUERY_PARAMS = re.compile(
    r"^(password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|session|sessionid|jwt|auth)$",
    re.IGNORECASE,
)

CSRF_FIELD_NAMES = re.compile(r"(csrf|xsrf|_token|authenticity_token|nonce|anti.?forgery)", re.IGNORECASE)

SECRET_BODY_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "Potential AWS access key ID exposed in response"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key material exposed in response"),
    (r"AIza[0-9A-Za-z\-_]{35}", "Potential Google API key exposed in response"),
]

VERSION_HEADER_RE = re.compile(r"([A-Za-z\-]+/\d+\.\d+(?:\.\d+)?)")

OPEN_REDIRECT_PARAMS = re.compile(r"^(next|redirect|redirect_uri|return|return_to|url|goto|dest|continue)$", re.IGNORECASE)

HTML_COMMENT_SECRET_RE = re.compile(r"<!--[^>]*\b(TODO|FIXME|password|secret|admin|debug|api.?key|staging|internal)\b[^>]*-->", re.IGNORECASE)


def analyze_transactions(transactions: list[dict[str, Any]]) -> list[PassiveFinding]:
    """Analyzes HTTP transactions stored in SQLite and returns deduplicated passive findings."""
    findings: dict[str, PassiveFinding] = {}

    def add(f: PassiveFinding) -> None:
        if f.fingerprint not in findings:
            findings[f.fingerprint] = f
        else:
            existing = findings[f.fingerprint]
            for tx_id in f.evidence_tx_ids:
                if tx_id not in existing.evidence_tx_ids:
                    existing.evidence_tx_ids.append(tx_id)

    for tx in transactions:
        tx_id = int(tx["id"])
        url = str(tx.get("url") or "")
        method = str(tx.get("method") or "GET").upper()
        status = tx.get("status_code")
        req_raw = str(tx.get("request_redacted") or tx.get("request_raw") or "")
        resp_raw = str(tx.get("response_redacted") or tx.get("response_raw") or "")
        parsed = urlparse(url)
        host = parsed.netloc or str(tx.get("host") or "")
        endpoint_base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.scheme else url
        _, req_headers, _, _ = split_http_message(req_raw)
        _, resp_headers, resp_header_list, resp_body = split_http_message(resp_raw)
        ctype = (resp_headers.get("content-type") or str(tx.get("content_type") or "")).lower()
        is_html = "text/html" in ctype or resp_body.lstrip()[:30].lower().startswith(("<!doctype html", "<html"))
        is_https = parsed.scheme == "https"

        # 1. Missing security headers (HTML responses, aggregated per host)
        if is_html and status and 200 <= int(status) < 400:
            missing_checks = [
                (
                    "content-security-policy",
                    "Missing Content-Security-Policy (CSP) Header",
                    "low",
                    "CWE-693",
                    "3.7 (Low)",
                    "The HTML response does not include a Content-Security-Policy header.",
                    "Without CSP, the browser has fewer built-in mitigations against cross-site scripting (XSS), clickjacking (via frame-ancestors), and unwanted third-party script execution.",
                    "Define a restrictive Content-Security-Policy starting with `default-src 'self'` and tight `script-src`, `object-src 'none'`, and `frame-ancestors 'none'` directives.",
                ),
                (
                    "x-content-type-options",
                    "Missing X-Content-Type-Options: nosniff Header",
                    "info",
                    "CWE-16",
                    "2.0 (Info)",
                    "The response omits `X-Content-Type-Options: nosniff`.",
                    "Browsers may MIME-sniff responses away from their declared Content-Type, increasing exposure if user-controlled files are served.",
                    "Set `X-Content-Type-Options: nosniff` on all HTTP responses.",
                ),
                (
                    "referrer-policy",
                    "Missing Referrer-Policy Header",
                    "info",
                    "CWE-200",
                    "2.0 (Info)",
                    "The response does not specify a `Referrer-Policy` header.",
                    "Full URLs (potentially containing IDs or query parameters) may be sent to third-party origins in the `Referer` header.",
                    "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
                ),
                (
                    "permissions-policy",
                    "Missing Permissions-Policy Header",
                    "info",
                    "CWE-693",
                    "2.0 (Info)",
                    "The HTML response omits a `Permissions-Policy` header.",
                    "Without an explicit `Permissions-Policy`, browser features (camera, microphone, geolocation, etc.) rely on browser defaults rather than least-privilege restrictions.",
                    "Add a restrictive `Permissions-Policy` header disabling unused browser capabilities (e.g. `camera=(), microphone=(), geolocation=()`).",
                ),
                (
                    "cross-origin-opener-policy",
                    "Missing Cross-Origin-Opener-Policy (COOP) Header",
                    "info",
                    "CWE-693",
                    "2.0 (Info)",
                    "The HTML response does not set `Cross-Origin-Opener-Policy`.",
                    "Missing cross-origin isolation headers weaken defenses against cross-window references and side-channel attacks on sensitive pages.",
                    "Consider setting `Cross-Origin-Opener-Policy: same-origin` (and `Cross-Origin-Resource-Policy: same-origin` where compatible).",
                ),
            ]
            for header, title, sev, cwe, cvss, desc, impact, rem in missing_checks:
                if header not in resp_headers:
                    add(
                        PassiveFinding(
                            fingerprint=_fp(f"missing-header:{header}", host),
                            title=title,
                            severity=sev,
                            confidence="firm",
                            category="security-headers",
                            cwe=cwe,
                            cvss_estimate=cvss,
                            endpoint=endpoint_base,
                            method=method,
                            description=desc,
                            impact=impact,
                            reproduction_steps=[
                                f"Send a `{method}` request to `{endpoint_base}`.",
                                f"Inspect the HTTP response headers and verify `{header}` is absent.",
                            ],
                            remediation=rem,
                            evidence_tx_ids=[tx_id],
                            evidence_excerpt=f"Status: {status}\nMissing header: {header}",
                        )
                    )

            has_frame_ancestors = "frame-ancestors" in resp_headers.get("content-security-policy", "").lower()
            if "x-frame-options" not in resp_headers and not has_frame_ancestors:
                add(
                    PassiveFinding(
                        fingerprint=_fp("clickjacking", host),
                        title="Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                        severity="low",
                        confidence="firm",
                        category="clickjacking",
                        cwe="CWE-1021",
                        cvss_estimate="3.5 (Low)",
                        endpoint=endpoint_base,
                        method=method,
                        description="Neither `X-Frame-Options` nor a CSP `frame-ancestors` directive is present on this HTML page.",
                        impact="An attacker could embed authenticated pages inside a hidden iframe and trick users into clicking unintended controls (UI redressing).",
                        reproduction_steps=[
                            f"Send a `{method}` request to `{endpoint_base}`.",
                            "Confirm both `X-Frame-Options` and CSP `frame-ancestors` are missing.",
                            "Verify in a harmless local test page whether the URL renders inside an `<iframe>`.",
                        ],
                        remediation="Add `Content-Security-Policy: frame-ancestors 'none'` (or an explicit allowlist) and `X-Frame-Options: DENY` / `SAMEORIGIN`.",
                        evidence_tx_ids=[tx_id],
                        evidence_excerpt=f"Status: {status}\nNo X-Frame-Options or CSP frame-ancestors header",
                    )
                )

            if is_https and "strict-transport-security" not in resp_headers:
                add(
                    PassiveFinding(
                        fingerprint=_fp("missing-hsts", host),
                        title="Missing Strict-Transport-Security (HSTS) Header",
                        severity="low",
                        confidence="firm",
                        category="transport-security",
                        cwe="CWE-319",
                        cvss_estimate="3.7 (Low)",
                        endpoint=endpoint_base,
                        method=method,
                        description="HTTPS response does not send `Strict-Transport-Security`.",
                        impact="First-time or downgraded HTTP visits remain vulnerable to SSL-stripping / man-in-the-middle interception on untrusted networks.",
                        remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` once HTTPS is confirmed everywhere.",
                        reproduction_steps=[
                            f"Request `{endpoint_base}` over HTTPS.",
                            "Observe `Strict-Transport-Security` is missing from response headers.",
                        ],
                        evidence_tx_ids=[tx_id],
                        evidence_excerpt=f"HTTPS {status} response missing Strict-Transport-Security",
                    )
                )

            # Unsafe CSP directives
            csp = resp_headers.get("content-security-policy", "")
            if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
                add(
                    PassiveFinding(
                        fingerprint=_fp("weak-csp", host),
                        title="Weak Content-Security-Policy Allows unsafe-inline / unsafe-eval",
                        severity="low",
                        confidence="firm",
                        category="security-headers",
                        cwe="CWE-693",
                        cvss_estimate="3.1 (Low)",
                        endpoint=endpoint_base,
                        method=method,
                        description=f"The CSP header weakens XSS defense with unsafe directives: `{csp[:240]}`.",
                        impact="Allowing `'unsafe-inline'` or `'unsafe-eval'` significantly lowers the protection CSP provides if an injection flaw exists.",
                        reproduction_steps=[
                            f"Request `{endpoint_base}`.",
                            "Inspect the `Content-Security-Policy` response header.",
                        ],
                        remediation="Replace `'unsafe-inline'`/`'unsafe-eval'` with cryptographic nonces or hashes.",
                        evidence_tx_ids=[tx_id],
                        evidence_excerpt=f"Content-Security-Policy: {csp[:240]}",
                    )
                )

        # 2. Insecure cookie attributes
        for hname, hval in resp_header_list:
            if hname != "set-cookie":
                continue
            cookie_name = hval.split("=", 1)[0].strip() if "=" in hval else "cookie"
            lower_val = hval.lower()
            flags_missing = []
            if "httponly" not in lower_val:
                flags_missing.append("HttpOnly")
            if is_https and "secure" not in lower_val:
                flags_missing.append("Secure")
            if "samesite" not in lower_val:
                flags_missing.append("SameSite")
            if flags_missing:
                is_sess_like = bool(re.search(r"(sess|sid|auth|token|jwt|login)", cookie_name, re.I))
                sev = "medium" if (is_sess_like and ("HttpOnly" in flags_missing or "Secure" in flags_missing)) else "low"
                add(
                    PassiveFinding(
                        fingerprint=_fp("cookie-flags", f"{host}:{cookie_name}"),
                        title=f"Cookie '{cookie_name}' Missing Recommended Attributes ({', '.join(flags_missing)})",
                        severity=sev,
                        confidence="firm",
                        category="session-management",
                        cwe="CWE-614" if "Secure" in flags_missing else "CWE-1004",
                        cvss_estimate="4.3 (Medium)" if sev == "medium" else "3.1 (Low)",
                        endpoint=endpoint_base,
                        method=method,
                        description=f"The `Set-Cookie` header for `{cookie_name}` omits: {', '.join(flags_missing)}.",
                        impact="Missing `HttpOnly` allows JavaScript to read session cookies if XSS occurs; missing `Secure` risks plaintext transmission over HTTP; missing `SameSite` weakens CSRF protection.",
                        reproduction_steps=[
                            f"Send a `{method}` request to `{endpoint_base}`.",
                            f"Inspect the `Set-Cookie` header for `{cookie_name}`.",
                            f"Note the missing attribute(s): {', '.join(flags_missing)}.",
                        ],
                        remediation=f"Set `{cookie_name}` with `HttpOnly`, `Secure` (on HTTPS), and `SameSite=Lax` or `Strict` as appropriate.",
                        evidence_tx_ids=[tx_id],
                        evidence_excerpt=f"Set-Cookie: {cookie_name}=[REDACTED]; missing {', '.join(flags_missing)}",
                    )
                )

        # 3. Permissive CORS
        acao = resp_headers.get("access-control-allow-origin", "")
        acac = resp_headers.get("access-control-allow-credentials", "").lower()
        req_origin = req_headers.get("origin", "")
        if acao == "*" and acac == "true":
            add(
                PassiveFinding(
                    fingerprint=_fp("cors-wildcard-creds", host),
                    title="Overly Permissive CORS Policy (Wildcard Origin with Credentials)",
                    severity="medium",
                    confidence="firm",
                    category="cors",
                    cwe="CWE-942",
                    cvss_estimate="5.3 (Medium)",
                    endpoint=endpoint_base,
                    method=method,
                    description="The response returns `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true`.",
                    impact="Indicates a misconfigured CORS policy; while modern browsers reject wildcard+credentials directly, servers with this pattern often reflect arbitrary `Origin` headers once tested.",
                    reproduction_steps=[
                        f"Send a `{method}` request to `{endpoint_base}`.",
                        "Observe both `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true`.",
                    ],
                    remediation="Replace wildcard CORS with a strict allowlist of trusted origins and set `Vary: Origin`.",
                    evidence_tx_ids=[tx_id],
                    evidence_excerpt=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                )
            )
        elif req_origin and acao and acao == req_origin and acac == "true" and urlparse(req_origin).netloc != host:
            add(
                PassiveFinding(
                    fingerprint=_fp("cors-reflected-origin", f"{host}:{endpoint_base}"),
                    title="Reflected Cross-Origin Resource Sharing (CORS) with Credentials Enabled",
                    severity="high",
                    confidence="tentative",
                    category="cors",
                    cwe="CWE-942",
                    cvss_estimate="7.1 (High)",
                    endpoint=endpoint_base,
                    method=method,
                    description=f"The server reflected untrusted `Origin: {req_origin}` in `Access-Control-Allow-Origin` while allowing credentials.",
                    impact="A malicious site could read authenticated cross-origin responses from this endpoint in a victim's browser.",
                    reproduction_steps=[
                        f"Send a `{method}` request to `{endpoint_base}` with an external `Origin` header.",
                        "Verify whether the server echoes that `Origin` with `Access-Control-Allow-Credentials: true`.",
                    ],
                    remediation="Validate `Origin` against an exact allowlist of trusted origins rather than echoing it back.",
                    evidence_tx_ids=[tx_id],
                    evidence_excerpt=f"Origin: {req_origin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                )
            )

        # 4. Verbose server/framework version disclosure
        for hdr in ("server", "x-powered-by", "x-aspnet-version"):
            val = resp_headers.get(hdr, "")
            if val and VERSION_HEADER_RE.search(val):
                add(
                    PassiveFinding(
                        fingerprint=_fp("version-header", f"{host}:{hdr}"),
                        title=f"Server/Framework Version Disclosure via '{hdr}' Header",
                        severity="info",
                        confidence="firm",
                        category="information-disclosure",
                        cwe="CWE-200",
                        cvss_estimate="2.0 (Info)",
                        endpoint=endpoint_base,
                        method=method,
                        description=f"The `{hdr}` header discloses specific software version details: `{val[:120]}`.",
                        impact="Helps attackers map exact software versions to known public vulnerabilities during reconnaissance.",
                        reproduction_steps=[
                            f"Request `{endpoint_base}`.",
                            f"Check the `{hdr}` header in the response.",
                        ],
                        remediation=f"Suppress or generalize the `{hdr}` header in your web server or framework configuration.",
                        evidence_tx_ids=[tx_id],
                        evidence_excerpt=f"{hdr}: {val[:120]}",
                    )
                )

        # 5. Sensitive params in URL query string
        if parsed.query:
            qparams = parse_qs(parsed.query, keep_blank_values=True)
            for pname in qparams:
                if SENSITIVE_QUERY_PARAMS.match(pname):
                    add(
                        PassiveFinding(
                            fingerprint=_fp("sensitive-query-param", f"{endpoint_base}:{pname}"),
                            title=f"Sensitive Parameter '{pname}' Passed in URL Query String",
                            severity="medium",
                            confidence="firm",
                            category="sensitive-data-exposure",
                            cwe="CWE-598",
                            cvss_estimate="5.3 (Medium)",
                            endpoint=endpoint_base,
                            method=method,
                            description=f"A sensitive parameter named `{pname}` appeared in the URL query string.",
                            impact="Query string parameters are routinely logged in proxy/web server logs, browser history, analytics, and `Referer` headers.",
                            reproduction_steps=[
                                f"Observe the `{method}` request URL targeting `{endpoint_base}`.",
                                f"Note parameter `{pname}` appears in the query string (value redacted in evidence).",
                            ],
                            remediation="Transmit credentials, tokens, and session identifiers in HTTP headers or POST request bodies instead of query parameters.",
                            evidence_tx_ids=[tx_id],
                            evidence_excerpt=f"{method} {endpoint_base}?{pname}=[REDACTED]",
                        )
                    )
                elif OPEN_REDIRECT_PARAMS.match(pname):
                    val = (qparams[pname] or [""])[0]
                    if val.startswith(("http://", "https://", "//")):
                        add(
                            PassiveFinding(
                                fingerprint=_fp("redirect-param", f"{endpoint_base}:{pname}"),
                                title=f"Potential Open Redirect Parameter '{pname}' Accepts Absolute URL",
                                severity="low",
                                confidence="tentative",
                                category="open-redirect",
                                cwe="CWE-601",
                                cvss_estimate="4.3 (Low)",
                                endpoint=endpoint_base,
                                method=method,
                                description=f"Parameter `{pname}` carried an absolute URL (`{val[:100]}`). Review server-side redirect validation in Burp Repeater.",
                                impact="If unvalidated, attackers can craft phishing links on a trusted domain that bounce victims to an external site.",
                                reproduction_steps=[
                                    f"Inspect `{method}` request to `{endpoint_base}` containing `{pname}`.",
                                    "Send the request to Burp Repeater and confirm whether an authorized benign host redirect is rejected by an allowlist.",
                                ],
                                remediation="Validate redirect targets against an allowlist of relative paths or explicitly approved hostnames.",
                                evidence_tx_ids=[tx_id],
                                evidence_excerpt=f"Query parameter {pname}={val[:120]}",
                            )
                        )

        # 6. Verbose error / stack traces & leaked key material
        if resp_body:
            for pattern, label in VERBOSE_ERROR_PATTERNS:
                m = re.search(pattern, resp_body)
                if m:
                    snippet = resp_body[max(0, m.start() - 40) : m.end() + 180].strip()
                    add(
                        PassiveFinding(
                            fingerprint=_fp("verbose-error", f"{endpoint_base}:{label}"),
                            title=f"Information Disclosure: {label}",
                            severity="medium",
                            confidence="firm",
                            category="error-handling",
                            cwe="CWE-209",
                            cvss_estimate="5.3 (Medium)",
                            endpoint=endpoint_base,
                            method=method,
                            description=f"The HTTP response body contains indicators of a verbose error/stack trace ({label}).",
                            impact="Reveals internal file paths, framework versions, SQL schema details, or execution flow useful for further attacks.",
                            reproduction_steps=[
                                f"Send `{method}` request to `{endpoint_base}`.",
                                "Inspect the response body for detailed error output.",
                            ],
                            remediation="Disable debug mode in production, return generic error messages to clients, and log full diagnostics server-side.",
                            evidence_tx_ids=[tx_id],
                            evidence_excerpt=snippet[:300],
                        )
                    )
                    break

            for pattern, label in SECRET_BODY_PATTERNS:
                m = re.search(pattern, resp_body)
                if m:
                    add(
                        PassiveFinding(
                            fingerprint=_fp("secret-in-body", f"{endpoint_base}:{label}"),
                            title=f"Potential Secret Exposure: {label}",
                            severity="high",
                            confidence="tentative",
                            category="secret-exposure",
                            cwe="CWE-798",
                            cvss_estimate="7.5 (High)",
                            endpoint=endpoint_base,
                            method=method,
                            description=f"A pattern matching sensitive key material was spotted in the response body ({label}). Value redacted from report.",
                            impact="Exposed credentials or private keys can allow unauthorized access to cloud infrastructure or internal services.",
                            reproduction_steps=[
                                f"Review the captured response from `{endpoint_base}` in Burp Proxy History.",
                                "Confirm whether the matched string is an active credential or a test fixture.",
                            ],
                            remediation="Remove secrets from client-facing responses, rotate any exposed credential immediately, and store keys server-side.",
                            evidence_tx_ids=[tx_id],
                            evidence_excerpt=f"Matched pattern: {label} (value redacted)",
                        )
                    )

            if is_html:
                cm = HTML_COMMENT_SECRET_RE.search(resp_body)
                if cm:
                    add(
                        PassiveFinding(
                            fingerprint=_fp("html-comment", endpoint_base),
                            title="Sensitive/Developer Note Found in HTML Comment",
                            severity="info",
                            confidence="firm",
                            category="information-disclosure",
                            cwe="CWE-615",
                            cvss_estimate="2.0 (Info)",
                            endpoint=endpoint_base,
                            method=method,
                            description="An HTML comment references developer or potentially sensitive terms (e.g., debug, staging, TODO, admin).",
                            impact="Internal notes or forgotten endpoints can reveal architecture clues and hidden attack surface.",
                            reproduction_steps=[
                                f"Fetch `{endpoint_base}` and view page source.",
                                "Inspect HTML comments in the response body.",
                            ],
                            remediation="Strip internal developer comments during build/deployment.",
                            evidence_tx_ids=[tx_id],
                            evidence_excerpt=cm.group(0)[:220],
                        )
                    )

                if is_https and re.search(r'(?:src|href)\s*=\s*["\']http://', resp_body, re.I):
                    add(
                        PassiveFinding(
                            fingerprint=_fp("mixed-content", endpoint_base),
                            title="Mixed Content Reference Over Plaintext HTTP",
                            severity="low",
                            confidence="firm",
                            category="transport-security",
                            cwe="CWE-319",
                            cvss_estimate="3.1 (Low)",
                            endpoint=endpoint_base,
                            method=method,
                            description="An HTTPS page references subresources over plaintext `http://`.",
                            impact="Active mixed content can allow network attackers to alter page behavior or leak context.",
                            reproduction_steps=[
                                f"Visit `{endpoint_base}` over HTTPS.",
                                "Inspect the HTML source for `src=\"http://...\"` or `href=\"http://...\"` references.",
                            ],
                            remediation="Serve all scripts, styles, and media over HTTPS (or relative URLs).",
                            evidence_tx_ids=[tx_id],
                            evidence_excerpt="HTML body contains http:// subresource reference on an HTTPS page.",
                        )
                    )

        # 7. Reflected query parameter heuristic (passive signal for Repeater triage)
        if is_html and parsed.query and resp_body:
            for pname, pvals in parse_qs(parsed.query).items():
                for val in pvals:
                    if len(val) >= 5 and re.match(r"^[A-Za-z0-9_\- ]+$", val) and val in resp_body:
                        add(
                            PassiveFinding(
                                fingerprint=_fp("param-reflection", f"{endpoint_base}:{pname}"),
                                title=f"Input Reflection Observed for Query Parameter '{pname}' (Manual Encoding Check)",
                                severity="info",
                                confidence="tentative",
                                category="input-reflection",
                                cwe="CWE-79",
                                cvss_estimate="N/A (Triage)",
                                endpoint=endpoint_base,
                                method=method,
                                description=f"The benign value supplied in query parameter `{pname}` appears reflected in the HTML response body. Verify output encoding in Burp Repeater.",
                                impact="If user input is reflected without proper context-aware encoding, it may lead to reflected cross-site scripting (XSS).",
                                reproduction_steps=[
                                    f"Send `{method}` request to `{endpoint_base}` with parameter `{pname}`.",
                                    "Locate the reflected value in the HTML response and verify whether HTML special characters are safely escaped in Burp Repeater.",
                                ],
                                remediation="Apply context-appropriate output encoding (HTML, attribute, JS, URL) for all untrusted input.",
                                evidence_tx_ids=[tx_id],
                                evidence_excerpt=f"Parameter '{pname}' value reflected in HTML response body.",
                            )
                        )
                        break

        # 8. Cache-Control on sensitive/auth/API responses (Category I.07)
        lower_path = parsed.path.lower()
        is_sensitive_path = any(
            k in lower_path for k in ("/account", "/profile", "/admin", "/settings", "/dashboard", "/billing", "/login", "/api/")
        )
        cache_ctrl = resp_headers.get("cache-control", "").lower()
        if (is_sensitive_path or "application/json" in ctype) and status and 200 <= int(status) < 300:
            if "no-store" not in cache_ctrl and "private" not in cache_ctrl:
                add(
                    PassiveFinding(
                        fingerprint=_fp("cache-control", endpoint_base),
                        title="Missing Cache-Control Protection (no-store/private) on Potentially Sensitive Response",
                        severity="info",
                        confidence="tentative",
                        category="security-headers",
                        cwe="CWE-524",
                        cvss_estimate="2.0 (Info)",
                        endpoint=endpoint_base,
                        method=method,
                        description=f"The response for `{endpoint_base}` does not specify `no-store` or `private` in `Cache-Control` (observed: `{cache_ctrl or 'absent'}`).",
                        impact="Shared proxies, CDNs, or browser caches on shared devices could retain sensitive user or API responses.",
                        reproduction_steps=[
                            f"Send `{method}` request to `{endpoint_base}`.",
                            "Inspect the `Cache-Control` response header.",
                        ],
                        remediation="Add `Cache-Control: no-store, private` to authenticated, account, and sensitive API responses.",
                        evidence_tx_ids=[tx_id],
                        evidence_excerpt=f"Cache-Control: {cache_ctrl or '<missing>'}",
                    )
                )

        # 9. Directory listing exposure (Category L.03)
        if is_html and resp_body and re.search(r"<title>\s*Index of /|<h1>\s*Index of /|\[To Parent Directory\]", resp_body, re.I):
            add(
                PassiveFinding(
                    fingerprint=_fp("dir-listing", endpoint_base),
                    title="Directory Listing Enabled on Web Server",
                    severity="medium",
                    confidence="firm",
                    category="server-configuration",
                    cwe="CWE-548",
                    cvss_estimate="5.3 (Medium)",
                    endpoint=endpoint_base,
                    method=method,
                    description="The response appears to expose an auto-generated directory index listing.",
                    impact="Exposes filenames, backups, scripts, and internal directory structure.",
                    reproduction_steps=[
                        f"Navigate to `{endpoint_base}`.",
                        "Observe the directory index listing in the HTML response.",
                    ],
                    remediation="Disable directory indexing (`Options -Indexes` in Apache, `autoindex off;` in Nginx).",
                    evidence_tx_ids=[tx_id],
                    evidence_excerpt="Response contains directory index title/heading ('Index of /').",
                )
            )

        # 10. Source map exposure (Category Q.10)
        if "sourcemap" in resp_headers or "x-sourcemap" in resp_headers or re.search(r"sourceMappingURL\s*=\s*\S+\.map", resp_body):
            smap = resp_headers.get("sourcemap") or resp_headers.get("x-sourcemap") or "sourceMappingURL reference"
            add(
                PassiveFinding(
                    fingerprint=_fp("source-map", host),
                    title="JavaScript Source Map Reference Exposed in Production",
                    severity="info",
                    confidence="firm",
                    category="information-disclosure",
                    cwe="CWE-540",
                    cvss_estimate="2.0 (Info)",
                    endpoint=endpoint_base,
                    method=method,
                    description="A source map header or `sourceMappingURL` directive was detected in a served response.",
                    impact="Public source maps reveal original unminified frontend source code, routes, comments, and internal API shapes.",
                    reproduction_steps=[
                        f"Inspect response headers/body for `{endpoint_base}`.",
                        "Confirm whether `.map` files are publicly accessible in production.",
                    ],
                    remediation="Do not deploy `.map` files or `sourceMappingURL` headers to public production hosts.",
                    evidence_tx_ids=[tx_id],
                    evidence_excerpt=f"SourceMap indicator: {smap[:140]}",
                )
            )

        # 11. Passive OAuth parameter checks (Category R.05–R.07)
        if parsed.query and any(k in lower_path for k in ("oauth", "authorize", "sso")):
            qparams = parse_qs(parsed.query, keep_blank_values=True)
            if "client_id" in qparams and "state" not in qparams:
                add(
                    PassiveFinding(
                        fingerprint=_fp("oauth-missing-state", endpoint_base),
                        title="OAuth Authorization Request Observed Without 'state' Parameter",
                        severity="medium",
                        confidence="tentative",
                        category="oauth-jwt",
                        cwe="CWE-352",
                        cvss_estimate="5.3 (Medium)",
                        endpoint=endpoint_base,
                        method=method,
                        description="An OAuth authorization URL includes `client_id` without a visible `state` parameter.",
                        impact="Omitting an unpredictable `state` parameter weakens CSRF protection on the OAuth callback flow (login CSRF).",
                        reproduction_steps=[
                            f"Inspect the OAuth request to `{endpoint_base}`.",
                            "Confirm whether `state` is enforced during callback handling.",
                        ],
                        remediation="Generate and strictly verify a per-session cryptographic `state` parameter on every OAuth flow.",
                        evidence_tx_ids=[tx_id],
                        evidence_excerpt="OAuth query contains client_id without state parameter.",
                    )
                )
            if "redirect_uri" in qparams:
                ruri = (qparams["redirect_uri"] or [""])[0]
                rnetloc = urlparse(ruri).netloc
                if rnetloc and rnetloc.lower() != host.lower():
                    add(
                        PassiveFinding(
                            fingerprint=_fp("oauth-redirect-uri", endpoint_base),
                            title="OAuth 'redirect_uri' Points to External Host (Manual Validation Check)",
                            severity="info",
                            confidence="tentative",
                            category="oauth-jwt",
                            cwe="CWE-601",
                            cvss_estimate="N/A (Triage)",
                            endpoint=endpoint_base,
                            method=method,
                            description=f"OAuth request includes cross-host `redirect_uri` target (`{rnetloc}`). Confirm strict server-side allowlisting manually.",
                            impact="Permissive `redirect_uri` matching can expose authorization codes or tokens to attacker-controlled origins.",
                            reproduction_steps=[
                                f"Review the OAuth URL targeting `{endpoint_base}`.",
                                "Verify the authorization server only permits exact pre-registered redirect URIs.",
                            ],
                            remediation="Enforce exact-match allowlists for all registered OAuth `redirect_uri` values.",
                            evidence_tx_ids=[tx_id],
                            evidence_excerpt=f"redirect_uri host: {rnetloc}",
                        )
                    )

        # 12. Passive JWT claim check (Category R.02/R.03) — inspects structural claims without storing tokens
        jwt_match = re.search(r"\b(eyJ[A-Za-z0-9_\-]{8,})\.(eyJ[A-Za-z0-9_\-]{8,})\.([A-Za-z0-9_\-]*)\b", resp_body)
        if jwt_match:
            _check_jwt_claims(jwt_match.group(1), jwt_match.group(2), endpoint_base, method, tx_id, add)

    return list(findings.values())


def _b64url_json(segment: str) -> Optional[dict[str, Any]]:
    import base64
    import json

    try:
        padded = segment + "=" * ((4 - len(segment) % 4) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _check_jwt_claims(
    header_b64: str,
    payload_b64: str,
    endpoint_base: str,
    method: str,
    tx_id: int,
    add_fn,
) -> None:
    header = _b64url_json(header_b64)
    payload = _b64url_json(payload_b64)
    if not header or not payload:
        return
    alg = str(header.get("alg") or "")
    issues = []
    if alg.lower() == "none":
        issues.append("alg is set to 'none'")
    if "exp" not in payload:
        issues.append("missing 'exp' expiration claim")
    if "iss" not in payload or "aud" not in payload:
        issues.append("missing 'iss' and/or 'aud' claim")
    if issues:
        add_fn(
            PassiveFinding(
                fingerprint=_fp("jwt-claims", f"{endpoint_base}:{','.join(issues)}"),
                title="JWT Token Observed With Weak/Missing Standard Claims",
                severity="medium" if alg.lower() == "none" else "low",
                confidence="tentative",
                category="oauth-jwt",
                cwe="CWE-347" if alg.lower() == "none" else "CWE-613",
                cvss_estimate="7.5 (High)" if alg.lower() == "none" else "3.7 (Low)",
                endpoint=endpoint_base,
                method=method,
                description=f"A JWT observed in the response had the following passive hygiene concern(s): {'; '.join(issues)} (token value redacted).",
                impact="Missing expiration or issuer/audience checks lengthen token exposure and risk cross-service token confusion.",
                reproduction_steps=[
                    f"Capture the response from `{endpoint_base}` in Burp Proxy.",
                    "Inspect the decoded JWT header and payload claims using Burp Decoder or JWT Editor (verify signature enforcement manually).",
                ],
                remediation="Require a strong asymmetric/HMAC algorithm (reject `none`), include `exp`, `iss`, and `aud` claims, and validate all claims server-side.",
                evidence_tx_ids=[tx_id],
                evidence_excerpt=f"JWT alg={alg!r}; concerns={issues} (token redacted)",
            )
        )


def analyze_pages_for_browser_security(pages: list[dict[str, Any]]) -> list[PassiveFinding]:
    """Passive checks over browser DOM metadata: storage keys, SRI, outdated JS libs, ws://."""
    findings: dict[str, PassiveFinding] = {}
    sensitive_storage_re = re.compile(r"(token|jwt|auth|session|secret|password|api.?key|refresh)", re.I)

    for page in pages:
        url = str(page.get("url") or "")
        meta = page.get("extra_meta") or {}
        shot = [page["screenshot_path"]] if page.get("screenshot_path") else []

        # Browser storage key names only (values never read)
        storage = meta.get("storage_keys") or {}
        for store_name in ("localStorage", "sessionStorage"):
            keys = [str(k) for k in (storage.get(store_name) or [])]
            flagged = [k for k in keys if sensitive_storage_re.search(k)]
            if flagged:
                fp = _fp("browser-storage", f"{urlparse(url).netloc}:{store_name}:{','.join(sorted(flagged))}")
                if fp not in findings:
                    findings[fp] = PassiveFinding(
                        fingerprint=fp,
                        title=f"Potentially Sensitive Key Name(s) in {store_name}",
                        severity="low",
                        confidence="tentative",
                        category="browser-security",
                        cwe="CWE-922",
                        cvss_estimate="3.7 (Low)",
                        endpoint=url,
                        method="GET",
                        description=f"`{store_name}` contains key name(s) that may hold authentication/session material: {', '.join(flagged[:10])}. Values were intentionally not read or stored.",
                        impact="Tokens stored in Web Storage (`localStorage`/`sessionStorage`) are readable by any JavaScript running in the origin if an XSS flaw occurs, unlike `HttpOnly` cookies.",
                        reproduction_steps=[
                            f"Open `{url}` in browser DevTools → Application → Storage → {store_name}.",
                            "Review whether sensitive tokens are stored there and whether they can be moved to `HttpOnly; Secure; SameSite` cookies.",
                        ],
                        remediation="Prefer short-lived `HttpOnly`, `Secure`, `SameSite` cookies for session credentials instead of Web Storage.",
                        evidence_screenshots=shot,
                        evidence_excerpt=f"{store_name} keys (values not read): {flagged[:10]}",
                    )

        # Third-party scripts missing SRI
        for script in meta.get("external_scripts") or []:
            src = str(script.get("src") or "")
            integrity = str(script.get("integrity") or "")
            if src and not integrity:
                fp = _fp("missing-sri", f"{urlparse(url).netloc}:{src}")
                if fp not in findings:
                    findings[fp] = PassiveFinding(
                        fingerprint=fp,
                        title="External Script Loaded Without Subresource Integrity (SRI)",
                        severity="info",
                        confidence="firm",
                        category="third-party-security",
                        cwe="CWE-829",
                        cvss_estimate="2.6 (Info)",
                        endpoint=url,
                        method="GET",
                        description=f"External script `{src}` is included without an `integrity` hash attribute.",
                        impact="If the third-party host or CDN is compromised, tampered JavaScript could execute in the origin.",
                        reproduction_steps=[
                            f"Visit `{url}` and inspect `<script src=\"{src}\">` in DevTools.",
                            "Confirm the `integrity` attribute is absent.",
                        ],
                        remediation="Add SHA-384 `integrity` and `crossorigin=\"anonymous\"` attributes for static third-party scripts, or self-host them.",
                        evidence_screenshots=shot,
                        evidence_excerpt=f"<script src=\"{src[:180]}\"> (no integrity attribute)",
                    )

        # Outdated JS library version hints
        for lib in meta.get("js_libraries") or []:
            lib_s = str(lib).lower()
            if lib_s.startswith("jquery/"):
                ver = lib_s.split("/", 1)[1]
                parts = ver.split(".")
                try:
                    major = int(parts[0])
                    minor = int(parts[1]) if len(parts) > 1 else 0
                except ValueError:
                    continue
                if major < 3 or (major == 3 and minor < 5):
                    fp = _fp("outdated-js", f"{urlparse(url).netloc}:{lib_s}")
                    if fp not in findings:
                        findings[fp] = PassiveFinding(
                            fingerprint=fp,
                            title=f"Potentially Outdated JavaScript Library Detected ({lib})",
                            severity="low",
                            confidence="firm",
                            category="dependency-security",
                            cwe="CWE-1104",
                            cvss_estimate="3.7 (Low)",
                            endpoint=url,
                            method="GET",
                            description=f"Detected `{lib}` in the live page runtime; jQuery versions below 3.5 have known historical security fixes.",
                            impact="Outdated client-side libraries may carry publicly known DOM manipulation or XSS-related vulnerabilities.",
                            reproduction_steps=[
                                f"Open `{url}` in browser DevTools Console.",
                                "Confirm the loaded library version and check against current advisories (e.g. `npm audit` / Trivy).",
                            ],
                            remediation="Upgrade the library to a currently supported, patched release.",
                            evidence_screenshots=shot,
                            evidence_excerpt=f"Runtime library version: {lib}",
                        )

        # Unencrypted WebSocket references
        for ws in meta.get("ws_references") or []:
            if str(ws).lower().startswith("ws://") and "127.0.0.1" not in ws and "localhost" not in ws:
                fp = _fp("insecure-ws", f"{urlparse(url).netloc}:{ws}")
                if fp not in findings:
                    findings[fp] = PassiveFinding(
                        fingerprint=fp,
                        title="Unencrypted WebSocket (ws://) Reference Detected",
                        severity="low",
                        confidence="firm",
                        category="transport-security",
                        cwe="CWE-319",
                        cvss_estimate="3.7 (Low)",
                        endpoint=url,
                        method="GET",
                        description=f"Page references plaintext WebSocket URL `{ws}`.",
                        impact="Data exchanged over `ws://` is not encrypted in transit and is vulnerable to interception or modification.",
                        reproduction_steps=[
                            f"Inspect page source/HTML on `{url}` for `{ws}`.",
                        ],
                        remediation="Switch WebSocket endpoints to `wss://` (TLS).",
                        evidence_excerpt=f"WebSocket reference: {ws}",
                    )

    return list(findings.values())


def findings_from_tls(tls_info: Optional[dict[str, Any]]) -> list[PassiveFinding]:
    """Converts direct read-only TLS assessment results into PassiveFinding objects."""
    if not tls_info:
        return []
    out: list[PassiveFinding] = []
    target = str(tls_info.get("target_url") or "")

    if not tls_info.get("is_https"):
        out.append(
            PassiveFinding(
                fingerprint=_fp("tls-no-https", target),
                title="Target Served Over Plaintext HTTP (No HTTPS)",
                severity="high",
                confidence="certain",
                category="transport-security",
                cwe="CWE-319",
                cvss_estimate="7.4 (High)",
                endpoint=target,
                method="GET",
                description="The target URL uses plaintext `http://` rather than HTTPS.",
                impact="Traffic can be observed or modified in transit on untrusted networks.",
                reproduction_steps=[f"Open `{target}` and observe unencrypted HTTP transport."],
                remediation="Enable HTTPS with a valid TLS certificate and redirect all HTTP requests to HTTPS.",
                evidence_excerpt=f"target_url={target}",
            )
        )
        return out

    if tls_info.get("cert_valid") is False:
        out.append(
            PassiveFinding(
                fingerprint=_fp("tls-invalid-cert", target),
                title="TLS Certificate Validation Failed",
                severity="high",
                confidence="certain",
                category="transport-security",
                cwe="CWE-295",
                cvss_estimate="7.4 (High)",
                endpoint=target,
                method="GET",
                description=f"Direct TLS handshake validation failed: {tls_info.get('cert_error')}",
                impact="Invalid or mismatched certificates break server authentication and enable interception warnings/risks.",
                reproduction_steps=[f"Connect directly via TLS to `{tls_info.get('host')}:{tls_info.get('port')}` and inspect the certificate chain."],
                remediation="Install a valid, trusted, non-expired certificate matching the target hostname.",
                evidence_excerpt=str(tls_info.get("cert_error") or ""),
            )
        )

    days = tls_info.get("days_until_expiry")
    if isinstance(days, int) and days < 14:
        out.append(
            PassiveFinding(
                fingerprint=_fp("tls-expiry", target),
                title="TLS Certificate Expired or Expiring Soon",
                severity="high" if days <= 0 else "low",
                confidence="certain",
                category="transport-security",
                cwe="CWE-298",
                cvss_estimate="7.4 (High)" if days <= 0 else "3.1 (Low)",
                endpoint=target,
                method="GET",
                description=f"TLS certificate expires in {days} day(s) (`{tls_info.get('cert_not_after')}`).",
                impact="An expired certificate breaks HTTPS trust and disrupts availability for users.",
                reproduction_steps=[f"Inspect certificate validity dates for `{tls_info.get('host')}`."],
                remediation="Renew and automate certificate rotation before expiration.",
                evidence_excerpt=f"notAfter={tls_info.get('cert_not_after')} ({days} days)",
            )
        )

    outdated = tls_info.get("outdated_protocols_accepted") or []
    if outdated:
        out.append(
            PassiveFinding(
                fingerprint=_fp("tls-outdated-proto", target),
                title=f"Deprecated TLS Protocol Version(s) Accepted ({', '.join(outdated)})",
                severity="medium",
                confidence="certain",
                category="transport-security",
                cwe="CWE-327",
                cvss_estimate="5.3 (Medium)",
                endpoint=target,
                method="GET",
                description=f"The server negotiated deprecated protocol version(s): {', '.join(outdated)}.",
                impact="TLS 1.0 and 1.1 are deprecated and suffer from weaker cryptographic protections.",
                reproduction_steps=[f"Verify TLS 1.0/1.1 rejection on `{tls_info.get('host')}:{tls_info.get('port')}` using `testssl.sh` or `openssl s_client`."],
                remediation="Disable TLS 1.0 and TLS 1.1 and allow only TLS 1.2 and TLS 1.3.",
                evidence_excerpt=f"Accepted deprecated protocols: {outdated}",
            )
        )

    if tls_info.get("http_redirects_to_https") is False:
        out.append(
            PassiveFinding(
                fingerprint=_fp("tls-no-redirect", target),
                title="Plaintext HTTP Does Not Redirect to HTTPS",
                severity="low",
                confidence="firm",
                category="transport-security",
                cwe="CWE-319",
                cvss_estimate="3.7 (Low)",
                endpoint=f"http://{tls_info.get('host')}/",
                method="GET",
                description=f"A direct request to `http://{tls_info.get('host')}/` did not return a 3xx redirect to `https://`.",
                impact="Users typing the bare hostname may remain on unencrypted HTTP.",
                reproduction_steps=[f"Request `http://{tls_info.get('host')}/` without following redirects and inspect the status and `Location` header."],
                remediation="Configure a 301/308 redirect from HTTP (port 80) to HTTPS (port 443).",
                evidence_excerpt=f"Location: {tls_info.get('http_redirect_location') or '<none>'}",
            )
        )

    return out


def analyze_pages_for_forms(pages: list[dict[str, Any]]) -> list[PassiveFinding]:
    """Checks captured HTML forms for missing anti-CSRF token fields and insecure HTTP actions."""
    findings: dict[str, PassiveFinding] = {}
    for page in pages:
        url = str(page.get("url") or "")
        parsed_page = urlparse(url)
        for form in page.get("forms") or []:
            method = str(form.get("method") or "GET").upper()
            action = str(form.get("action") or url)
            inputs = form.get("inputs") or []
            if method == "POST":
                has_csrf = any(
                    CSRF_FIELD_NAMES.search(str(i.get("name") or ""))
                    or CSRF_FIELD_NAMES.search(str(i.get("id") or ""))
                    for i in inputs
                )
                is_password_form = any(str(i.get("type") or "").lower() == "password" for i in inputs)
                if not has_csrf:
                    fp = _fp("missing-csrf", f"{parsed_page.netloc}{parsed_page.path}:{action}")
                    if fp not in findings:
                        findings[fp] = PassiveFinding(
                            fingerprint=fp,
                            title="POST Form Lacks Apparent Anti-CSRF Token Field",
                            severity="medium" if not is_password_form else "low",
                            confidence="tentative",
                            category="csrf",
                            cwe="CWE-352",
                            cvss_estimate="4.3 (Medium)" if not is_password_form else "3.1 (Low)",
                            endpoint=url,
                            method="POST",
                            description=f"A POST form targeting `{action}` does not contain an obvious CSRF token input field. Confirm whether the app enforces `SameSite` cookies or custom headers.",
                            impact="Without CSRF protection (synchronizer token, SameSite cookie policy, or Origin/Referer checks), an attacker may trick authenticated users into submitting unintended state-changing requests.",
                            reproduction_steps=[
                                f"Navigate to `{url}` and inspect the form submitting via POST to `{action}`.",
                                "Confirm whether a hidden anti-CSRF token field is missing and check cookie `SameSite` attributes.",
                                "Validate in Burp Repeater whether the endpoint accepts cross-origin requests without a CSRF token.",
                            ],
                            remediation="Include unpredictable per-session/per-request CSRF tokens on state-changing requests and set `SameSite=Lax` or `Strict` on session cookies.",
                            evidence_screenshots=[page["screenshot_path"]] if page.get("screenshot_path") else [],
                            evidence_excerpt=f"POST form action={action} inputs={[i.get('name') for i in inputs if i.get('name')]}",
                        )
            if parsed_page.scheme == "https" and action.lower().startswith("http://"):
                fp = _fp("insecure-form-action", f"{url}:{action}")
                if fp not in findings:
                    findings[fp] = PassiveFinding(
                        fingerprint=fp,
                        title="HTTPS Page Submits Form Over Plaintext HTTP",
                        severity="high",
                        confidence="firm",
                        category="transport-security",
                        cwe="CWE-319",
                        cvss_estimate="6.5 (Medium)",
                        endpoint=url,
                        method=method,
                        description=f"A form hosted on HTTPS submits data to plaintext HTTP URL `{action}`.",
                        impact="Form submissions (including credentials or personal data) could be intercepted or modified in transit.",
                        reproduction_steps=[
                            f"Open `{url}` over HTTPS.",
                            f"Inspect the form `action` attribute pointing to `{action}`.",
                        ],
                        remediation="Update the form action to use HTTPS or a relative path.",
                        evidence_excerpt=f"action={action}",
                    )
    return list(findings.values())
