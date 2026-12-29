from fastapi.testclient import TestClient

from firecracker.reporter import generate_reports
from firecracker.store import EvidenceStore
from firecracker.web import create_app


def test_web_ui_serves_html_and_runs_api(tmp_path):
    db = tmp_path / "evidence.db"
    reports_dir = tmp_path / "reports"
    store = EvidenceStore(db)
    try:
        run_id = store.create_run(
            target_url="https://app.example.com",
            authorized_hosts=["app.example.com"],
            authorization_ref="TEST-UI",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=False,
            llm_provider="ollama",
            llm_model="test-model",
            scope_dict={"window": {"start": "2026-01-01", "end": "2026-12-31"}},
        )
        store.record_finding(
            run_id,
            source="passive_analyzer",
            fingerprint="fp1",
            title="Missing HSTS",
            severity="low",
            confidence="firm",
            category="transport-security",
            endpoint="https://app.example.com/",
            description="No HSTS header.",
            impact="Downgrade risk.",
            reproduction_steps=["Fetch /"],
            remediation="Add HSTS.",
        )
        store.update_run(run_id, status="completed", finished=True)
        generate_reports(store, run_id, reports_dir=reports_dir, llm=None)
    finally:
        store.close()

    app = create_app(
        db_path=str(db),
        evidence_dir=str(tmp_path / "evidence"),
        reports_dir=str(reports_dir),
    )
    client = TestClient(app)

    home = client.get("/")
    assert home.status_code == 200
    assert "Fire Cracker" in home.text

    status = client.get("/api/status")
    assert status.status_code == 200
    assert "ollama" in status.json()
    assert "burp_proxy" in status.json()

    runs = client.get("/api/runs")
    assert runs.status_code == 200
    assert len(runs.json()) == 1
    assert runs.json()[0]["id"] == run_id

    detail = client.get(f"/api/runs/{run_id}")
    assert detail.status_code == 200
    assert detail.json()["artifacts"]["has_assessment"] is True
    assert detail.json()["artifacts"]["has_checklist"] is True
    assert len(detail.json()["artifacts"]["bug_bounty_files"]) == 1

    bb_file = detail.json()["artifacts"]["bug_bounty_files"][0]
    bb = client.get(f"/api/runs/{run_id}/bug-bounty/{bb_file}")
    assert bb.status_code == 200
    assert "Missing HSTS" in bb.text

    # Path traversal blocked
    trav = client.get(f"/api/runs/{run_id}/bug-bounty/..%2F..%2Fevidence.db")
    assert trav.status_code in (403, 404)

    # Scan rejected without authorization checkbox
    bad = client.post(
        "/api/scans",
        json={
            "target_url": "https://app.example.com",
            "authorization_ref": "Own site",
            "authorized_confirmed": False,
        },
    )
    assert bad.status_code == 400
    assert "authorization" in bad.json()["detail"].lower()

    # Non-local Ollama URL blocked
    bad_ol = client.get("/api/models?base_url=https://example.org")
    assert bad_ol.status_code == 400

    # OpenRouter key check never leaks env var
    bad_or = client.post(
        "/api/scans",
        json={
            "target_url": "https://app.example.com",
            "authorization_ref": "Own site",
            "authorized_confirmed": True,
            "llm_provider": "openrouter",
            "llm_model": "anthropic/claude-sonnet-4",
            "use_llm": True,
        },
    )
    assert bad_or.status_code in (400, 409)
