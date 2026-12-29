import json
from pathlib import Path

from firecracker.reporter import generate_reports
from firecracker.scorecard import compute_scorecard
from firecracker.store import EvidenceStore


def test_store_report_and_scorecard(tmp_path):
    db = tmp_path / "evidence.db"
    store = EvidenceStore(db)
    try:
        run_id = store.create_run(
            target_url="https://app.example.com",
            authorized_hosts=["app.example.com"],
            authorization_ref="ENG-TEST",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=True,
            llm_provider="ollama",
            llm_model="test-model",
            scope_dict={"window": {"start": "2026-01-01", "end": "2026-12-31"}},
        )
        store.record_page(run_id, url="https://app.example.com/", title="Home")
        tx_id = store.record_http_transaction(
            run_id,
            source="burp_proxy",
            method="GET",
            url="https://app.example.com/",
            host="app.example.com",
            port=443,
            status_code=200,
            request_redacted="GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
            response_redacted="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Hi</html>",
            dedup_key="k1",
        )
        fid, inserted = store.record_finding(
            run_id,
            source="passive_analyzer",
            fingerprint="fp-csp",
            title="Missing Content-Security-Policy (CSP) Header",
            severity="low",
            confidence="firm",
            category="security-headers",
            cwe="CWE-693",
            cvss_estimate="3.7 (Low)",
            endpoint="https://app.example.com/",
            method="GET",
            description="CSP header absent.",
            impact="Reduced defense against XSS.",
            reproduction_steps=["Fetch /", "Check headers"],
            remediation="Add CSP.",
            evidence_tx_ids=[tx_id],
        )
        assert inserted and fid == "FC-001"
        _, inserted2 = store.record_finding(
            run_id,
            source="passive_analyzer",
            fingerprint="fp-csp",
            title="Duplicate",
            severity="low",
            confidence="firm",
            category="security-headers",
            endpoint="https://app.example.com/",
            description="dup",
            impact="dup",
            reproduction_steps=["dup"],
            remediation="dup",
        )
        assert not inserted2

        store.update_run(run_id, status="completed", stats={"steps": 1}, finished=True)
        artifacts = generate_reports(store, run_id, reports_dir=tmp_path / "reports", llm=None)
        assert Path(artifacts["assessment_report"]).exists()
        assert len(artifacts["bug_bounty_reports"]) == 1
        bb_text = Path(artifacts["bug_bounty_reports"][0]).read_text(encoding="utf-8")
        assert "Missing Content-Security-Policy" in bb_text
        assert "## Steps to Reproduce" in bb_text
        assert "## Impact" in bb_text
        assert "## Remediation" in bb_text

        baseline = tmp_path / "baseline.json"
        baseline.write_text(
            json.dumps(
                {
                    "expected": [
                        {"id": "csp", "category": "security-headers", "title_contains": "CSP"},
                        {"id": "hsts", "category": "transport-security", "title_contains": "HSTS"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        sc = compute_scorecard(store, run_id, baseline)
        assert sc["true_positives"] == 1
        assert sc["false_negatives"] == 1
        assert sc["false_positives"] == 0

        # Second run must be able to create its own FC-001 without UNIQUE constraint failure
        run_id_2 = store.create_run(
            target_url="https://other.example.com",
            authorized_hosts=["other.example.com"],
            authorization_ref="ENG-TEST-2",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=False,
            llm_provider="ollama",
            llm_model="test-model",
            scope_dict={"window": {"start": "2026-01-01", "end": "2026-12-31"}},
        )
        fid2, ins2 = store.record_finding(
            run_id_2,
            source="passive_analyzer",
            fingerprint="fp-hsts",
            title="Missing HSTS",
            severity="low",
            confidence="firm",
            category="transport-security",
            endpoint="https://other.example.com/",
            description="No HSTS",
            impact="Downgrade",
            reproduction_steps=["Check"],
            remediation="Add HSTS",
        )
        assert ins2 and fid2 == "FC-001"
    finally:
        store.close()


def test_legacy_findings_pk_migration(tmp_path):
    import sqlite3

    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        CREATE TABLE runs (
            id TEXT PRIMARY KEY, target_url TEXT NOT NULL, authorized_hosts TEXT NOT NULL,
            authorization_ref TEXT NOT NULL, mode TEXT NOT NULL, browser_backend TEXT NOT NULL,
            burp_enabled INTEGER NOT NULL, burp_edition TEXT, llm_provider TEXT NOT NULL,
            llm_model TEXT, scope_json TEXT NOT NULL, status TEXT NOT NULL,
            started_at TEXT NOT NULL, finished_at TEXT, summary TEXT, stats_json TEXT
        );
        CREATE TABLE findings (
            id TEXT PRIMARY KEY, run_id TEXT NOT NULL, source TEXT NOT NULL,
            fingerprint TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
            confidence TEXT NOT NULL, category TEXT NOT NULL, cwe TEXT, cvss_estimate TEXT,
            endpoint TEXT NOT NULL, method TEXT, description TEXT NOT NULL, impact TEXT NOT NULL,
            reproduction_steps TEXT NOT NULL, remediation TEXT NOT NULL,
            evidence_tx_ids TEXT NOT NULL, evidence_screenshots TEXT NOT NULL,
            evidence_excerpt TEXT, raw_metadata_json TEXT, created_at TEXT NOT NULL,
            UNIQUE(run_id, fingerprint)
        );
        INSERT INTO runs VALUES ('r1','https://a.test','["a.test"]','ref','passive','playwright',0,NULL,'ollama','m','{}','completed','2026-01-01',NULL,NULL,NULL);
        INSERT INTO findings VALUES ('FC-001','r1','passive','fp1','Old Finding','low','firm','cat','','','https://a.test/','GET','d','i','[]','r','[]','[]','','{}','2026-01-01');
        """
    )
    conn.commit()
    conn.close()

    store = EvidenceStore(db)
    try:
        r2 = store.create_run(
            target_url="https://b.test",
            authorized_hosts=["b.test"],
            authorization_ref="ref2",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=False,
            llm_provider="ollama",
            llm_model="m",
            scope_dict={},
        )
        fid2, ins2 = store.record_finding(
            r2,
            source="passive",
            fingerprint="fp2",
            title="New Finding",
            severity="low",
            confidence="firm",
            category="cat",
            endpoint="https://b.test/",
            description="d",
            impact="i",
            reproduction_steps=["s"],
            remediation="r",
        )
        assert ins2 and fid2 == "FC-001"
        assert len(store.get_findings("r1")) == 1
        assert len(store.get_findings(r2)) == 1
    finally:
        store.close()
