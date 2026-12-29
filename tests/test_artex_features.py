import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from firecracker.asset_graph import build_asset_graph
from firecracker.config import ScopeConfig
from firecracker.reporter import generate_reports
from firecracker.scope import ScopeGate, ScopeViolationError, is_never_listed_host
from firecracker.store import EvidenceStore
from firecracker.web import create_app


def test_egress_never_list_and_denied_hosts():
    assert is_never_listed_host("169.254.169.254") is True
    assert is_never_listed_host("metadata.google.internal") is True
    assert is_never_listed_host("0.0.0.0") is True
    assert is_never_listed_host("fe80::1") is True
    assert is_never_listed_host("example.com") is False

    cfg = ScopeConfig.model_validate(
        {
            "target_url": "https://app.example.com",
            "authorized_hosts": ["*.example.com"],
            "denied_hosts": ["admin.example.com"],
            "authorization_ref": "TEST-DENY",
            "window": {"start": "2026-01-01", "end": "2026-12-31"},
        }
    )
    gate = ScopeGate(cfg, now_fn=lambda: datetime(2026, 6, 1, tzinfo=timezone.utc))
    assert gate.is_host_allowed("api.example.com", 443) is True
    assert gate.is_host_allowed("admin.example.com", 443) is False
    assert gate.is_host_allowed("169.254.169.254", 80) is False

    with pytest.raises(ScopeViolationError):
        gate.enforce_url("https://admin.example.com/panel")
    with pytest.raises(ScopeViolationError):
        gate.enforce_url("http://169.254.169.254/latest/meta-data/")


def test_asset_graph_and_api_endpoint(tmp_path):
    db = tmp_path / "ev.db"
    reports_dir = tmp_path / "reports"
    store = EvidenceStore(db)
    try:
        run_id = store.create_run(
            target_url="https://app.example.com/",
            authorized_hosts=["app.example.com"],
            authorization_ref="TEST-GRAPH",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=True,
            llm_provider="ollama",
            llm_model="test",
            scope_dict={"window": {"start": "2026-01-01", "end": "2026-12-31"}},
        )
        store.update_run(
            run_id,
            status="completed",
            stats={"recon": {"dns_ips": ["93.184.216.34"]}},
            finished=True,
        )
        store.record_page(
            run_id,
            url="https://app.example.com/",
            title="Home",
            forms=[{"method": "POST", "action": "/contact", "inputs": [{"name": "email"}]}],
            extra_meta={
                "external_scripts": [{"src": "https://cdn.example.net/app.js", "integrity": ""}],
                "ws_references": ["wss://app.example.com/ws"],
            },
        )
        tx_id = store.record_http_transaction(
            run_id,
            source="burp_proxy",
            method="GET",
            url="https://app.example.com/api/items",
            host="app.example.com",
            port=443,
            status_code=200,
            content_type="application/json",
            request_redacted="GET /api/items HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            response_redacted="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[]",
            dedup_key="g1",
        )
        store.record_finding(
            run_id,
            source="passive_analyzer",
            fingerprint="fp-g1",
            title="Missing CSP",
            severity="low",
            confidence="firm",
            category="security-headers",
            endpoint="https://app.example.com/",
            description="No CSP",
            impact="XSS hardening gap",
            reproduction_steps=["Fetch /"],
            remediation="Add CSP",
            evidence_tx_ids=[tx_id],
        )

        artifacts = generate_reports(store, run_id, reports_dir=reports_dir, llm=None)
        graph_file = Path(artifacts["asset_graph"])
        assert graph_file.exists()
        g_disk = json.loads(graph_file.read_text(encoding="utf-8"))
        rels = {e["relation"] for e in g_disk["edges"]}
        assert {"resolves_to", "serves", "exposes_form", "loads_script", "connects_ws", "exposes_api", "has_finding", "evidenced_by"} <= rels
    finally:
        store.close()

    app = create_app(db_path=str(db), evidence_dir=str(tmp_path / "ev"), reports_dir=str(reports_dir))
    client = TestClient(app)
    resp = client.get(f"/api/runs/{run_id}/asset-graph")
    assert resp.status_code == 200
    assert resp.json()["stats"]["total_edges"] >= 8
