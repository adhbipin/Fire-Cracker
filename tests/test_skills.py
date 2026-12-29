from pathlib import Path

from fastapi.testclient import TestClient

from firecracker.reporter import generate_reports
from firecracker.skills_loader import (
    format_skills_for_prompt,
    get_skill_by_id,
    load_skills,
    select_relevant_skills,
)
from firecracker.store import EvidenceStore
from firecracker.web import create_app


def test_skills_library_loads_valid_defensive_markdown():
    skills = load_skills()
    assert len(skills) >= 10
    ids = {s.id for s in skills}
    assert "application-security-testing" in ids
    assert "framework-react-nextjs-vercel" in ids
    assert "framework-supabase" in ids
    assert "code-security-review" in ids
    assert "fix-and-retest" in ids
    assert get_skill_by_id("web-app-review") is not None


def test_dynamic_skill_selection_caps_at_5_and_matches_stack():
    selected = select_relevant_skills(
        target_url="https://demo.vercel.app/",
        txs=[
            {
                "url": "https://demo.vercel.app/assets/supabase.js",
                "content_type": "application/javascript",
                "response_redacted": "HTTP/1.1 200 OK\r\nX-Vercel-Id: abc\r\n\r\nsupabase.co rest/v1",
            }
        ],
        findings=[{"category": "security-headers", "title": "Missing CSP", "endpoint": "https://demo.vercel.app/"}],
        whitebox_enabled=True,
        max_skills=5,
    )
    assert len(selected) == 5
    selected_ids = {s.id for s in selected}
    assert "framework-react-nextjs-vercel" in selected_ids
    assert "framework-supabase" in selected_ids
    prompt_block = format_skills_for_prompt(selected, max_chars=1600)
    assert "Active assessment skills" in prompt_block
    assert len(prompt_block) <= 1700


def test_skills_in_report_and_web_api(tmp_path):
    db = tmp_path / "ev.db"
    reports_dir = tmp_path / "reports"
    store = EvidenceStore(db)
    try:
        run_id = store.create_run(
            target_url="https://my-app.vercel.app/",
            authorized_hosts=["my-app.vercel.app"],
            authorization_ref="TEST-SKILLS",
            mode="passive",
            browser_backend="playwright",
            burp_enabled=False,
            llm_provider="ollama",
            llm_model="test",
            scope_dict={
                "window": {"start": "2026-01-01", "end": "2026-12-31"},
                "skills": ["framework-supabase"],
            },
        )
        store.update_run(run_id, status="completed", finished=True)
        artifacts = generate_reports(store, run_id, reports_dir=reports_dir, llm=None)
        rep_text = Path(artifacts["assessment_report"]).read_text(encoding="utf-8")
        assert "Contextual Defensive Skill Playbooks" in rep_text
        assert "framework-supabase" in rep_text
        assert "framework-react-nextjs-vercel" in rep_text
    finally:
        store.close()

    app = create_app(db_path=str(db), evidence_dir=str(tmp_path / "ev"), reports_dir=str(reports_dir))
    client = TestClient(app)

    r_list = client.get("/api/skills")
    assert r_list.status_code == 200
    assert len(r_list.json()) >= 10

    r_one = client.get("/api/skills/framework-supabase")
    assert r_one.status_code == 200
    assert "Row-Level Security" in r_one.json()["body"]

    r_run = client.get(f"/api/runs/{run_id}")
    assert r_run.status_code == 200
    active_ids = [s["id"] for s in r_run.json()["active_skills"]]
    assert "framework-supabase" in active_ids
    assert len(active_ids) <= 5
