import base64
import json
from pathlib import Path

from firecracker.checklist import CHECKLIST_SPEC, evaluate_checklist
from firecracker.passive import (
    analyze_pages_for_browser_security,
    analyze_transactions,
    findings_from_tls,
)
from firecracker.reporter import generate_reports
from firecracker.store import EvidenceStore


def _make_jwt(header: dict, payload: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(payload)}.sig"


def test_checklist_covers_all_23_categories():
    codes = [c[0] for c in CHECKLIST_SPEC]
    assert len(codes) == 23
    assert codes == [chr(ord("A") + i) for i in range(23)]


def test_expanded_passive_checks():
    jwt = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "user1"})
    txs = [
        {
            "id": 1,
            "method": "GET",
            "url": "https://app.example.com/api/oauth/authorize?client_id=abc&redirect_uri=https://other.example/cb",
            "host": "app.example.com",
            "status_code": 200,
            "content_type": "application/json",
            "request_redacted": "GET /api/oauth/authorize HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            "response_redacted": (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "SourceMap: app.js.map\r\n\r\n"
                f'{{"token": "{jwt}"}}'
            ),
        },
        {
            "id": 2,
            "method": "GET",
            "url": "https://app.example.com/files/",
            "host": "app.example.com",
            "status_code": 200,
            "content_type": "text/html",
            "request_redacted": "GET /files/ HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            "response_redacted": (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html\r\n\r\n"
                "<html><title>Index of /files/</title></html>"
            ),
        },
    ]
    findings = analyze_transactions(txs)
    titles = " | ".join(f.title for f in findings)
    assert "Permissions-Policy" in titles
    assert "COOP" in titles
    assert "Cache-Control" in titles
    assert "Directory Listing" in titles
    assert "Source Map" in titles
    assert "state" in titles
    assert "redirect_uri" in titles
    assert "JWT Token Observed" in titles


def test_browser_security_and_tls_passive_findings():
    pages = [
        {
            "url": "https://app.example.com/",
            "screenshot_path": "/tmp/s.png",
            "forms": [{"method": "POST", "action": "/upload", "inputs": [{"name": "file", "type": "file"}]}],
            "extra_meta": {
                "storage_keys": {"localStorage": ["auth_token", "theme"], "sessionStorage": []},
                "external_scripts": [{"src": "https://cdn.example.net/lib.js", "integrity": ""}],
                "js_libraries": ["jquery/2.2.4"],
                "ws_references": ["ws://app.example.com/socket"],
            },
        }
    ]
    b_findings = analyze_pages_for_browser_security(pages)
    b_titles = " | ".join(f.title for f in b_findings)
    assert "localStorage" in b_titles
    assert "Subresource Integrity" in b_titles
    assert "jquery/2.2.4" in b_titles
    assert "WebSocket" in b_titles

    tls_info = {
        "target_url": "https://app.example.com/",
        "is_https": True,
        "host": "app.example.com",
        "port": 443,
        "cert_valid": True,
        "cert_subject": "app.example.com",
        "cert_issuer": "Example CA",
        "cert_not_after": "Jan 01 00:00:00 2027 GMT",
        "days_until_expiry": 3,
        "hostname_match": True,
        "negotiated_protocol": "TLSv1.3",
        "negotiated_cipher": "TLS_AES_256_GCM_SHA384 (256 bits)",
        "outdated_protocols_accepted": ["TLSv1.0"],
        "http_redirects_to_https": False,
        "http_redirect_location": "",
    }
    t_findings = findings_from_tls(tls_info)
    t_titles = " | ".join(f.title for f in t_findings)
    assert "Expiring Soon" in t_titles
    assert "TLSv1.0" in t_titles
    assert "Redirect to HTTPS" in t_titles


def test_checklist_evaluation_and_report_matrix(tmp_path):
    store = EvidenceStore(tmp_path / "ev.db")
    try:
        run_id = store.create_run(
            target_url="https://app.example.com",
            authorized_hosts=["app.example.com"],
            authorization_ref="TEST-AUTH",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=True,
            llm_provider="ollama",
            llm_model="test",
            scope_dict={"window": {"start": "2026-01-01", "end": "2026-12-31"}},
        )
        store.record_page(
            run_id,
            url="https://app.example.com/login",
            title="Login",
            forms=[{"method": "POST", "action": "/login", "inputs": [{"name": "file", "type": "file"}]}],
            extra_meta={"ws_references": ["ws://app.example.com/ws"]},
        )
        tx_id = store.record_http_transaction(
            run_id,
            source="burp_proxy",
            method="GET",
            url="https://app.example.com/api/items?id=42",
            host="app.example.com",
            port=443,
            status_code=200,
            content_type="application/json",
            request_redacted="GET /api/items?id=42 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            response_redacted="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
            dedup_key="api1",
        )
        tls_info = {
            "target_url": "https://app.example.com",
            "is_https": True,
            "host": "app.example.com",
            "port": 443,
            "cert_valid": True,
            "hostname_match": True,
            "days_until_expiry": 90,
            "cert_not_after": "Mar 30 00:00:00 2027 GMT",
            "negotiated_protocol": "TLSv1.3",
            "negotiated_cipher": "TLS_AES_256_GCM_SHA384 (256 bits)",
            "outdated_protocols_accepted": [],
            "http_redirects_to_https": True,
            "http_redirect_location": "https://app.example.com/",
        }
        store.record_finding(
            run_id,
            source="passive_analyzer",
            fingerprint="fp-hsts",
            title="Missing Strict-Transport-Security (HSTS) Header",
            severity="low",
            confidence="firm",
            category="transport-security",
            endpoint="https://app.example.com/",
            description="No HSTS",
            impact="Downgrade risk",
            reproduction_steps=["Check headers"],
            remediation="Add HSTS",
            evidence_tx_ids=[tx_id],
        )
        pages = store.get_pages(run_id)
        txs = store.get_http_transactions(run_id)
        findings = store.get_findings(run_id)
        cl = evaluate_checklist(pages=pages, txs=txs, findings=findings, tls_info=tls_info)
        assert cl["total_categories"] == 23
        assert cl["totals"].get("Pass", 0) > 0
        assert cl["totals"].get("Fail", 0) > 0
        assert cl["totals"].get("Not tested", 0) > 0
        inv = cl["manual_handoff_inventory"]
        assert "GET https://app.example.com/api/items" in inv["api_endpoints"]
        assert "id" in inv["query_parameters"]["https://app.example.com/api/items"]
        assert len(inv["file_uploads"]) == 1

        store.update_run(run_id, status="completed", tls_info=tls_info, checklist=cl, finished=True)
        artifacts = generate_reports(store, run_id, reports_dir=tmp_path / "reports", llm=None)
        cm_path = Path(artifacts["checklist_matrix"])
        assert cm_path.exists()
        cm_text = cm_path.read_text(encoding="utf-8")
        assert "## A. Authentication Testing" in cm_text
        assert "## W. Source Code Security Review" in cm_text
        assert "Manual Verification Handoff Inventory" in cm_text
        assert "FC-001" in cm_text
        rep_text = Path(artifacts["assessment_report"]).read_text(encoding="utf-8")
        assert "23-Category VAPT Checklist Summary" in rep_text
    finally:
        store.close()


def test_burp_https_default_scheme_and_h06_timeout_guard():
    from firecracker.burp import _parse_http_history_item
    from firecracker.recon import extract_passive_js_hints, findings_from_recon

    raw = {
        "request": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "response": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>",
    }
    entry = _parse_http_history_item(raw, default_scheme="https", default_port=443)
    assert entry is not None
    assert entry.url.startswith("https://")
    assert entry.port == 443

    # H.06 must NOT pass if TLS handshake timed out (no negotiated_protocol)
    cl = evaluate_checklist(
        pages=[],
        txs=[],
        findings=[],
        tls_info={
            "is_https": True,
            "cert_valid": None,
            "negotiated_protocol": "",
            "outdated_protocols_accepted": [],
        },
    )
    h_items = {it["id"]: it for c in cl["categories"] if c["code"] == "H" for it in c["items"]}
    assert h_items["H.06"]["status"] == "Not tested"
    assert "not_tested_breakdown" in cl

    hints = extract_passive_js_hints(
        [
            {
                "url": "https://example.com/assets/supabase.js",
                "content_type": "application/javascript",
                "response_redacted": 'const u = "https://abc.supabase.co/rest/v1"; const p = "/api/v1/items";',
            }
        ]
    )
    assert "Supabase" in hints["js_tech"]
    assert "/api/v1/items" in hints["js_apis"]

    rf = findings_from_recon(
        "https://example.com/",
        {"options_allow": ["GET", "OPTIONS", "TRACE"], "options_risky_methods": ["TRACE"], "custom_404_has_default_banner": True, "custom_404_status": 404},
    )
    assert len(rf) == 2


def test_checklist_cdn_server_config_and_testssl_status():
    txs = [
        {
            "id": 1,
            "method": "GET",
            "url": "https://demo.vercel.app/",
            "host": "demo.vercel.app",
            "status_code": 200,
            "content_type": "text/html",
            "request_redacted": "GET / HTTP/1.1\r\nHost: demo.vercel.app\r\n\r\n",
            "response_redacted": "HTTP/1.1 200 OK\r\nX-Vercel-Id: sfo1::abc\r\nContent-Type: text/html\r\n\r\n<html></html>",
        }
    ]
    findings = [
        {"id": "FC-001", "category": "security-headers", "title": "Missing CSP"},
    ]
    cl_weak = evaluate_checklist(
        pages=[],
        txs=txs,
        findings=findings,
        tls_info={
            "is_https": True,
            "negotiated_protocol": "TLSv1.3",
            "negotiated_cipher": "TLS_AES_128_GCM_SHA256 (128 bits)",
            "outdated_protocols_accepted": [],
            "testssl_weak_ciphers": ["cipherlist_OBSOLETED: offered"],
        },
    )
    by_id = {it["id"]: it for c in cl_weak["categories"] for it in c["items"]}
    assert by_id["H.07"]["status"] == "Fail"
    assert by_id["S.11"]["status"] == "Fail"
    assert by_id["L.06"]["status"] == "Fail"

    cl_clean = evaluate_checklist(
        pages=[],
        txs=txs,
        findings=[],
        tls_info={
            "is_https": True,
            "negotiated_protocol": "TLSv1.3",
            "negotiated_cipher": "TLS_AES_128_GCM_SHA256 (128 bits)",
            "outdated_protocols_accepted": [],
            "testssl_weak_ciphers": [],
        },
    )
    by_id_clean = {it["id"]: it for c in cl_clean["categories"] for it in c["items"]}
    assert by_id_clean["H.07"]["status"] == "Pass"
    assert by_id_clean["S.11"]["status"] == "Pass"
    assert by_id_clean["L.06"]["status"] == "Pass"


def test_inspect_tls_and_redirect_returns_assessment_object():
    from firecracker.config import ScopeConfig
    from firecracker.scope import ScopeGate
    from firecracker.tls_check import inspect_tls_and_redirect

    cfg = ScopeConfig.model_validate(
        {
            "target_url": "http://127.0.0.1:18080/",
            "authorized_hosts": ["127.0.0.1:18080"],
            "authorization_ref": "UNIT-TEST",
            "window": {"start": "2026-01-01", "end": "2027-12-31"},
        }
    )
    res = inspect_tls_and_redirect(cfg.target_url, ScopeGate(cfg))
    assert res is not None
    assert res.to_dict()["is_https"] is False
