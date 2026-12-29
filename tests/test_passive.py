from firecracker.passive import analyze_pages_for_forms, analyze_transactions


def test_passive_analyzer_detects_headers_cookies_cors_and_errors():
    txs = [
        {
            "id": 1,
            "method": "GET",
            "url": "https://app.example.com/search?token=secret123&q=helloWorld",
            "host": "app.example.com",
            "status_code": 200,
            "content_type": "text/html",
            "request_redacted": "GET /search HTTP/1.1\r\nHost: app.example.com\r\nOrigin: https://other.test\r\n\r\n",
            "response_redacted": (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html\r\n"
                "Server: nginx/1.18.0\r\n"
                "Set-Cookie: sessionid=[REDACTED]\r\n"
                "Access-Control-Allow-Origin: https://other.test\r\n"
                "Access-Control-Allow-Credentials: true\r\n\r\n"
                "<html><!-- TODO: remove debug endpoint -->"
                "<p>Results for helloWorld</p>"
                "<pre>Traceback (most recent call last): ValueError</pre></html>"
            ),
        }
    ]
    findings = analyze_transactions(txs)
    cats = {f.category for f in findings}
    assert "security-headers" in cats
    assert "clickjacking" in cats
    assert "transport-security" in cats
    assert "session-management" in cats
    assert "cors" in cats
    assert "information-disclosure" in cats
    assert "sensitive-data-exposure" in cats
    assert "error-handling" in cats
    assert "input-reflection" in cats


def test_form_analysis_detects_missing_csrf_and_http_action():
    pages = [
        {
            "url": "https://app.example.com/settings",
            "screenshot_path": "/tmp/shot.png",
            "forms": [
                {
                    "action": "http://app.example.com/update",
                    "method": "POST",
                    "inputs": [{"name": "email", "type": "email", "id": "email"}],
                }
            ],
        }
    ]
    findings = analyze_pages_for_forms(pages)
    cats = {f.category for f in findings}
    assert "csrf" in cats
    assert "transport-security" in cats
