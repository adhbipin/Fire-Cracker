from fastapi.testclient import TestClient

from firecracker.checklist import evaluate_checklist
from firecracker.reporter import generate_reports
from firecracker.store import EvidenceStore
from firecracker.web import create_app
from firecracker.whitebox import run_whitebox_audit


def test_whitebox_audit_detects_hygiene_and_redacts_secrets(tmp_path):
    repo = tmp_path / "sample_repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)

    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    (repo / "src" / "app.js").write_text(
        f'const key = "{fake_aws}";\n'
        'const tok = Math.random().toString(36);\n'
        'const digest = md5("x");\n'
        'el.innerHTML = userInput;\n',
        encoding="utf-8",
    )
    (repo / "Dockerfile").write_text("FROM node:latest\nCMD [\"node\", \"app.js\"]\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@main\n",
        encoding="utf-8",
    )
    (repo / "main.tf").write_text(
        'resource "aws_s3_bucket" "b" { acl = "public-read" }\n'
        'cidr_blocks = ["0.0.0.0/0"]\n',
        encoding="utf-8",
    )
    (repo / "package.json").write_text('{"name":"demo"}', encoding="utf-8")

    res = run_whitebox_audit(repo, run_npm_audit=False)
    assert res["files_scanned"] >= 5
    ev = res["item_evaluations"]
    assert ev["W.02"]["status"] == "Fail"
    assert ev["T.01"]["status"] == "Fail"
    assert ev["S.04"]["status"] == "Fail"
    assert ev["S.06"]["status"] == "Fail"
    assert ev["S.12"]["status"] == "Fail"
    assert ev["O.08"]["status"] == "Fail"  # manifest without lockfile
    assert ev["K.05"]["status"] == "Pass"
    # Secret value must never appear verbatim in findings or notes
    serialized = str(res)
    assert fake_aws not in serialized


def test_checklist_manual_overrides_and_whitebox_api(tmp_path):
    repo = tmp_path / "clean_repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import secrets\nfrom pydantic import BaseModel\n# bcrypt hashing\ndef login_required(f): return f\n",
        encoding="utf-8",
    )

    db = tmp_path / "ev.db"
    reports_dir = tmp_path / "reports"
    store = EvidenceStore(db)
    try:
        run_id = store.create_run(
            target_url="https://example.test",
            authorized_hosts=["example.test"],
            authorization_ref="TEST-WB",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=False,
            llm_provider="ollama",
            llm_model="test",
            scope_dict={"window": {"start": "2026-01-01", "end": "2026-12-31"}},
        )
        store.update_run(run_id, status="completed", finished=True)
        generate_reports(store, run_id, reports_dir=reports_dir, llm=None)
    finally:
        store.close()

    app = create_app(db_path=str(db), evidence_dir=str(tmp_path / "ev"), reports_dir=str(reports_dir))
    client = TestClient(app)

    # Attach white-box audit to existing run
    wb_resp = client.post(f"/api/runs/{run_id}/whitebox", json={"source_dir": str(repo)})
    assert wb_resp.status_code == 200
    assert wb_resp.json()["files_scanned"] == 1

    # Record manual verification result for a checklist item (e.g. A.01)
    ov_resp = client.post(
        f"/api/runs/{run_id}/checklist/A.01",
        json={"status": "Pass", "note": "Verified login manually with test account in Burp"},
    )
    assert ov_resp.status_code == 200
    assert ov_resp.json()["status"] == "Pass"

    # Unknown item rejected
    bad_ov = client.post(f"/api/runs/{run_id}/checklist/Z.99", json={"status": "Pass"})
    assert bad_ov.status_code == 400

    # Detail API reflects both white-box audit and manual override
    det = client.get(f"/api/runs/{run_id}").json()
    items = {it["id"]: it for c in det["checklist"]["categories"] for it in c["items"]}
    assert items["A.01"]["status"] == "Pass"
    assert items["A.01"]["source"] == "manual"
    assert "Verified login manually" in items["A.01"]["note"]
    assert items["W.01"]["status"] == "Pass"
    assert items["W.01"]["source"] == "whitebox"
    assert items["W.04"]["status"] == "Pass"
    assert items["W.11"]["status"] == "Pass"
    assert items["F.04"]["status"] == "Pass"

    # Checklist Markdown matrix reflects override
    md = client.get(f"/api/runs/{run_id}/report/checklist").text
    assert "Verified login manually" in md
