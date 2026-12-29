"""Local FastAPI web server powering the Fire Cracker UI (127.0.0.1 only by default)."""

from __future__ import annotations

import json
import os
import threading
import uuid
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from firecracker.asset_graph import build_asset_graph
from firecracker.browser import check_opencode_browse_status
from firecracker.burp import check_tcp_port
from firecracker.checklist import CHECKLIST_SPEC, evaluate_checklist
from firecracker.whitebox import run_whitebox_audit
from firecracker.config import (
    BrowserConfig,
    BudgetConfig,
    BurpConfig,
    LlmConfig,
    ScopeConfig,
    StorageConfig,
    WindowConfig,
)
from firecracker.llm import LlmClient, list_ollama_models
from firecracker.orchestrator import Orchestrator
from firecracker.reporter import generate_reports
from firecracker.scope import ScopeViolationError
from firecracker.skills_loader import get_skill_by_id, load_skills, select_relevant_skills
from firecracker.store import EvidenceStore

STATIC_DIR = Path(__file__).resolve().parent / "static"


class StartScanRequest(BaseModel):
    target_url: str
    authorization_ref: str = Field(..., min_length=2)
    authorized_confirmed: bool = False
    llm_provider: Literal["ollama", "openrouter"] = "ollama"
    llm_model: Optional[str] = None
    ollama_url: str = "http://127.0.0.1:11434"
    use_llm: bool = True
    use_burp: bool = True
    burp_proxy_url: str = "http://127.0.0.1:8080"
    burp_mcp_url: str = "http://127.0.0.1:9876"
    browser_backend: Literal["playwright", "opencode_browse", "auto"] = "playwright"
    headless: bool = True
    ignore_https_errors: Optional[bool] = None
    max_pages: int = Field(default=10, ge=1, le=200)
    max_steps: int = Field(default=15, ge=1, le=300)
    source_dir: Optional[str] = None
    skills: list[str] = Field(default_factory=list)
    auto_launch: bool = True


class LaunchServicesRequest(BaseModel):
    burp: bool = True
    ollama: bool = True
    browser_backend: Literal["playwright", "opencode_browse", "auto"] = "opencode_browse"


class ChecklistOverrideRequest(BaseModel):
    status: Literal["Pass", "Fail", "Not tested", "N/A"]
    note: str = ""


class WhiteboxRunRequest(BaseModel):
    source_dir: str = Field(..., min_length=1)


class RegenerateRequest(BaseModel):
    use_llm: bool = False
    llm_provider: Optional[Literal["ollama", "openrouter"]] = None
    llm_model: Optional[str] = None


class JobManager:
    """Tracks background scan jobs with a single-scan concurrency cap."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._active_job_id: Optional[str] = None

    def start(self, cfg: ScopeConfig, *, use_llm: bool) -> dict[str, Any]:
        with self._lock:
            if self._active_job_id is not None:
                active = self._jobs.get(self._active_job_id)
                if active and active["status"] == "running":
                    raise HTTPException(
                        status_code=409,
                        detail=f"A scan is already running ({self._active_job_id}). Wait for it to finish.",
                    )
            job_id = uuid.uuid4().hex[:10]
            job: dict[str, Any] = {
                "job_id": job_id,
                "target_url": cfg.target_url,
                "llm_provider": cfg.llm.provider,
                "llm_model": cfg.llm.model or "auto",
                "browser_backend": cfg.browser.backend,
                "burp_enabled": cfg.burp.enabled,
                "status": "running",
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": None,
                "run_id": None,
                "logs": [],
                "error": None,
                "reports": None,
            }
            self._jobs[job_id] = job
            self._active_job_id = job_id

        def append_log(msg: str) -> None:
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
            with self._lock:
                job["logs"].append(f"[{ts}] {msg}")
                if len(job["logs"]) > 300:
                    job["logs"] = job["logs"][-300:]

        def worker() -> None:
            try:
                append_log(f"Starting passive assessment for {cfg.target_url}")
                orch = Orchestrator(cfg, status_cb=append_log, use_llm=use_llm)
                result = orch.run()
                with self._lock:
                    job["status"] = "completed"
                    job["run_id"] = result["run_id"]
                    job["reports"] = result["reports"]
                    job["finished_at"] = datetime.now(timezone.utc).isoformat()
                append_log(f"Completed run {result['run_id']} ({result['reports']['total_findings']} finding(s)).")
            except Exception as exc:
                with self._lock:
                    job["status"] = "failed"
                    job["error"] = str(exc)
                    job["finished_at"] = datetime.now(timezone.utc).isoformat()
                append_log(f"Error: {exc}")
            finally:
                with self._lock:
                    if self._active_job_id == job_id:
                        self._active_job_id = None

        threading.Thread(target=worker, daemon=True, name=f"fc-scan-{job_id}").start()
        return self.get(job_id)

    def get(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                raise HTTPException(status_code=404, detail="Job not found")
            return {**job, "logs": list(job["logs"])}

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            items = [{**j, "logs": list(j["logs"])} for j in self._jobs.values()]
        items.sort(key=lambda x: x["started_at"], reverse=True)
        return items


def _host_entry_from_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Enter a valid http:// or https:// URL.")
    host = parsed.hostname.lower()
    if parsed.port and parsed.port not in (80, 443):
        return f"{host}:{parsed.port}"
    return host


def _safe_child_path(base_dir: Path, rel_path: str) -> Path:
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / rel_path).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise HTTPException(status_code=403, detail="Invalid report path.")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="Report file not found.")
    return candidate


def create_app(
    *,
    db_path: str = "evidence/firecracker.db",
    evidence_dir: str = "evidence",
    reports_dir: str = "reports",
    ollama_url: str = "http://127.0.0.1:11434",
    burp_proxy_url: str = "http://127.0.0.1:8080",
    burp_mcp_url: str = "http://127.0.0.1:9876",
    browse_bin: str = "/Users/bipin/.local/bin/browse",
    playwright_bin: str = "/opt/homebrew/bin/playwright-mcp",
) -> FastAPI:
    app = FastAPI(title="Fire Cracker Local UI", docs_url=None, redoc_url=None)
    jobs = JobManager()
    reports_root = Path(reports_dir)

    def _open_store() -> EvidenceStore:
        return EvidenceStore(db_path)

    @app.get("/", response_class=HTMLResponse)
    def index() -> FileResponse:
        html_path = STATIC_DIR / "index.html"
        if not html_path.is_file():
            raise HTTPException(status_code=500, detail="UI assets missing.")
        return FileResponse(html_path, media_type="text/html; charset=utf-8")

    @app.get("/api/models")
    def get_models(base_url: str = ollama_url) -> dict[str, Any]:
        # Only allow querying configured base URL or loopback Ollama URLs
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise HTTPException(status_code=400, detail="Only local Ollama URLs are allowed.")
        try:
            models = list_ollama_models(base_url, timeout=4.0)
            return {
                "online": True,
                "base_url": base_url,
                "models": [
                    {
                        "name": m.name,
                        "capabilities": m.capabilities,
                        "context_length": m.context_length,
                        "supports_tools": "tools" in m.capabilities,
                    }
                    for m in models
                ],
                "openrouter_configured": bool(os.environ.get("OPENROUTER_API_KEY")),
            }
        except Exception as exc:
            return {
                "online": False,
                "base_url": base_url,
                "models": [],
                "error": str(exc),
                "openrouter_configured": bool(os.environ.get("OPENROUTER_API_KEY")),
            }

    @app.get("/api/status")
    def get_status() -> dict[str, Any]:
        proxy_up = check_tcp_port(burp_proxy_url)
        mcp_up = check_tcp_port(burp_mcp_url)
        pw_ok = Path(playwright_bin).exists()
        browse = check_opencode_browse_status(browse_bin)
        models_info = get_models(ollama_url)
        return {
            "burp_proxy": {"online": proxy_up, "url": burp_proxy_url},
            "burp_mcp": {"online": mcp_up, "url": burp_mcp_url},
            "playwright": {"online": pw_ok, "path": playwright_bin},
            "opencode_browse": {
                "online": bool(browse.get("connected")),
                "state": browse.get("pairingState") or "offline",
                "hint": browse.get("nextStep") or browse.get("error") or "",
            },
            "ollama": models_info,
            "openrouter_configured": bool(os.environ.get("OPENROUTER_API_KEY")),
            "active_jobs": [j["job_id"] for j in jobs.list() if j["status"] == "running"],
        }

    @app.post("/api/scans")
    def start_scan(req: StartScanRequest) -> dict[str, Any]:
        if not req.authorized_confirmed:
            raise HTTPException(
                status_code=400,
                detail="Confirm written authorization or ownership of the target before starting.",
            )
        host_entry = _host_entry_from_url(req.target_url)
        today = date.today()
        end_date = today + timedelta(days=30)

        if req.llm_provider == "ollama":
            parsed_ol = urlparse(req.ollama_url)
            if parsed_ol.hostname not in {"127.0.0.1", "localhost", "::1"}:
                raise HTTPException(status_code=400, detail="Only local Ollama URLs are permitted.")
            llm_base = req.ollama_url
        else:
            llm_base = "https://openrouter.ai/api/v1"
            if req.use_llm and not os.environ.get("OPENROUTER_API_KEY"):
                raise HTTPException(
                    status_code=400,
                    detail="OPENROUTER_API_KEY is not set in the environment.",
                )
            if req.use_llm and not (req.llm_model or "").strip():
                raise HTTPException(status_code=400, detail="Enter an OpenRouter model ID.")

        ignore_tls = (
            req.ignore_https_errors
            if req.ignore_https_errors is not None
            else req.use_burp
        )
        try:
            cfg = ScopeConfig(
                target_url=req.target_url.strip(),
                authorized_hosts=[host_entry],
                authorization_ref=req.authorization_ref.strip(),
                notes="Started from Fire Cracker Local UI (passive read-only mode).",
                source_dir=(req.source_dir or "").strip() or None,
                skills=[s.strip() for s in req.skills if s.strip()][:5],
                auto_launch=req.auto_launch,
                window=WindowConfig(start=today.isoformat(), end=end_date.isoformat()),
                budget=BudgetConfig(max_pages=req.max_pages, max_steps=req.max_steps),
                browser=BrowserConfig(
                    backend=req.browser_backend,
                    headless=req.headless,
                    ignore_https_errors=ignore_tls,
                    browse_bin=browse_bin,
                    playwright_bin=playwright_bin,
                ),
                burp=BurpConfig(
                    enabled=req.use_burp,
                    proxy_url=req.burp_proxy_url,
                    mcp_sse_url=req.burp_mcp_url,
                ),
                llm=LlmConfig(
                    provider=req.llm_provider,
                    base_url=llm_base,
                    model=(req.llm_model or "").strip() or None,
                    use_llm_for_report=req.use_llm,
                ),
                storage=StorageConfig(
                    db_path=db_path,
                    evidence_dir=evidence_dir,
                    reports_dir=reports_dir,
                ),
            )
        except (ValueError, ScopeViolationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return jobs.start(cfg, use_llm=req.use_llm)

    @app.get("/api/jobs")
    def list_jobs() -> list[dict[str, Any]]:
        return jobs.list()

    @app.get("/api/jobs/{job_id}")
    def get_job(job_id: str) -> dict[str, Any]:
        return jobs.get(job_id)

    @app.get("/api/runs")
    def list_runs() -> list[dict[str, Any]]:
        store = _open_store()
        try:
            runs = store.list_runs(limit=50)
            out = []
            for r in runs:
                findings = store.get_findings(r["id"])
                counts = dict(Counter(f["severity"].lower() for f in findings))
                cl = json.loads(r["checklist_json"]) if r.get("checklist_json") else None
                out.append(
                    {
                        "id": r["id"],
                        "target_url": r["target_url"],
                        "status": r["status"],
                        "browser_backend": r["browser_backend"],
                        "burp_enabled": r["burp_enabled"],
                        "burp_edition": r.get("burp_edition"),
                        "llm_provider": r["llm_provider"],
                        "llm_model": r.get("llm_model"),
                        "started_at": r["started_at"],
                        "finished_at": r.get("finished_at"),
                        "total_findings": len(findings),
                        "finding_counts": counts,
                        "checklist_totals": cl.get("totals") if cl else None,
                    }
                )
            return out
        finally:
            store.close()

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        store = _open_store()
        try:
            run = store.get_run(run_id)
            if not run:
                raise HTTPException(status_code=404, detail="Run not found.")
            findings = store.get_findings(run_id)
            pages = store.get_pages(run_id)
            txs = store.get_http_transactions(run_id)
            overrides = store.get_checklist_overrides(run_id)
            checklist = evaluate_checklist(
                pages=pages,
                txs=txs,
                findings=findings,
                tls_info=run.get("tls_info"),
                recon_info=(run.get("stats") or {}).get("recon"),
                whitebox_result=run.get("whitebox"),
                overrides=overrides,
            )
            wb = run.get("whitebox")
            run_dir = reports_root / run_id
            bb_dir = run_dir / "bug_bounty_reports"
            bb_files = (
                sorted(p.name for p in bb_dir.glob("*.md")) if bb_dir.is_dir() else []
            )
            return {
                "run": {
                    "id": run["id"],
                    "target_url": run["target_url"],
                    "authorization_ref": run["authorization_ref"],
                    "authorized_hosts": run["authorized_hosts"],
                    "status": run["status"],
                    "mode": run["mode"],
                    "browser_backend": run["browser_backend"],
                    "burp_enabled": run["burp_enabled"],
                    "burp_edition": run.get("burp_edition"),
                    "llm_provider": run["llm_provider"],
                    "llm_model": run.get("llm_model"),
                    "started_at": run["started_at"],
                    "finished_at": run.get("finished_at"),
                    "summary": run.get("summary"),
                    "stats": run.get("stats") or {},
                    "tls_info": run.get("tls_info"),
                },
                "pages_count": len(pages),
                "http_transactions_count": len(txs),
                "findings": findings,
                "checklist": checklist,
                "checklist_totals": checklist.get("totals") or {},
                "not_tested_breakdown": checklist.get("not_tested_breakdown") or {},
                "checklist_items": checklist.get("total_items", 0),
                "whitebox_summary": (
                    {
                        "source_dir": wb.get("source_dir"),
                        "files_scanned": wb.get("files_scanned"),
                        "npm_audit": wb.get("npm_audit"),
                        "tools_available": wb.get("tools_available"),
                    }
                    if wb
                    else None
                ),
                "active_skills": [
                    {**s.to_summary(), "body": s.body}
                    for s in select_relevant_skills(
                        target_url=run["target_url"],
                        pages=pages,
                        txs=txs,
                        findings=findings,
                        whitebox_enabled=bool(wb),
                        requested_ids=(run.get("scope") or {}).get("skills") or [],
                        max_skills=5,
                    )
                ],
                "artifacts": {
                    "has_assessment": (run_dir / "assessment_report.md").is_file(),
                    "has_checklist": (run_dir / "checklist_matrix.md").is_file(),
                    "has_summary": (run_dir / "summary.json").is_file(),
                    "bug_bounty_files": bb_files,
                },
            }
        finally:
            store.close()

    @app.get("/api/runs/{run_id}/asset-graph")
    def get_asset_graph(run_id: str) -> dict[str, Any]:
        store = _open_store()
        try:
            run = store.get_run(run_id)
            if not run:
                raise HTTPException(status_code=404, detail="Run not found.")
            return build_asset_graph(
                run=run,
                pages=store.get_pages(run_id),
                txs=store.get_http_transactions(run_id),
                findings=store.get_findings(run_id),
            )
        finally:
            store.close()

    @app.get("/api/runs/{run_id}/report/{kind}")
    def read_report(run_id: str, kind: str) -> PlainTextResponse:
        run_dir = reports_root / run_id
        name_map = {
            "assessment": "assessment_report.md",
            "checklist": "checklist_matrix.md",
            "summary": "summary.json",
        }
        if kind not in name_map:
            raise HTTPException(status_code=400, detail="Unknown report kind.")
        target = _safe_child_path(run_dir, name_map[kind])
        media = "application/json" if kind == "summary" else "text/markdown; charset=utf-8"
        return PlainTextResponse(target.read_text(encoding="utf-8"), media_type=media)

    @app.get("/api/runs/{run_id}/bug-bounty/{filename}")
    def read_bug_bounty(run_id: str, filename: str) -> PlainTextResponse:
        bb_dir = reports_root / run_id / "bug_bounty_reports"
        target = _safe_child_path(bb_dir, filename)
        return PlainTextResponse(target.read_text(encoding="utf-8"), media_type="text/markdown; charset=utf-8")

    @app.post("/api/runs/{run_id}/regenerate")
    def regenerate_run_report(run_id: str, req: RegenerateRequest) -> JSONResponse:
        store = _open_store()
        try:
            run = store.get_run(run_id)
            if not run:
                raise HTTPException(status_code=404, detail="Run not found.")
            llm = None
            if req.use_llm:
                raw_llm = dict((run.get("scope") or {}).get("llm") or {})
                if req.llm_provider:
                    raw_llm["provider"] = req.llm_provider
                    raw_llm["base_url"] = (
                        ollama_url
                        if req.llm_provider == "ollama"
                        else "https://openrouter.ai/api/v1"
                    )
                if req.llm_model:
                    raw_llm["model"] = req.llm_model
                llm = LlmClient(LlmConfig.model_validate(raw_llm))
            artifacts = generate_reports(store, run_id, reports_dir=reports_dir, llm=llm)
            return JSONResponse(artifacts)
        finally:
            store.close()

    valid_item_ids = {item_id for _, _, items in CHECKLIST_SPEC for item_id, _, _ in items}

    @app.post("/api/runs/{run_id}/checklist/{item_id}")
    def update_checklist_item(run_id: str, item_id: str, req: ChecklistOverrideRequest) -> dict[str, Any]:
        if item_id not in valid_item_ids:
            raise HTTPException(status_code=400, detail=f"Unknown checklist item ID: {item_id}")
        store = _open_store()
        try:
            run = store.get_run(run_id)
            if not run:
                raise HTTPException(status_code=404, detail="Run not found.")
            store.set_checklist_override(run_id, item_id, status=req.status, note=req.note)
            pages = store.get_pages(run_id)
            txs = store.get_http_transactions(run_id)
            findings = store.get_findings(run_id)
            overrides = store.get_checklist_overrides(run_id)
            checklist = evaluate_checklist(
                pages=pages,
                txs=txs,
                findings=findings,
                tls_info=run.get("tls_info"),
                recon_info=(run.get("stats") or {}).get("recon"),
                whitebox_result=run.get("whitebox"),
                overrides=overrides,
            )
            store.update_run(run_id, checklist=checklist)
            generate_reports(store, run_id, reports_dir=reports_dir, llm=None)
            return {
                "item_id": item_id,
                "status": req.status,
                "note": req.note,
                "checklist_totals": checklist.get("totals") or {},
                "not_tested_breakdown": checklist.get("not_tested_breakdown") or {},
            }
        finally:
            store.close()

    @app.post("/api/runs/{run_id}/whitebox")
    def attach_whitebox(run_id: str, req: WhiteboxRunRequest) -> dict[str, Any]:
        store = _open_store()
        try:
            run = store.get_run(run_id)
            if not run:
                raise HTTPException(status_code=404, detail="Run not found.")
            try:
                wb = run_whitebox_audit(req.source_dir)
            except FileNotFoundError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            for wf in wb.get("findings") or []:
                store.record_finding(
                    run_id,
                    source="whitebox_sast",
                    fingerprint=wf["fingerprint"],
                    title=wf["title"],
                    severity=wf["severity"],
                    confidence=wf["confidence"],
                    category=wf["category"],
                    cwe=wf.get("cwe", ""),
                    cvss_estimate=wf.get("cvss_estimate", ""),
                    endpoint=wf["endpoint"],
                    method=wf.get("method", "SAST"),
                    description=wf["description"],
                    impact=wf["impact"],
                    reproduction_steps=wf["reproduction_steps"],
                    remediation=wf["remediation"],
                    evidence_excerpt=wf.get("evidence_excerpt", ""),
                )
            store.update_run(run_id, whitebox=wb)
            generate_reports(store, run_id, reports_dir=reports_dir, llm=None)
            updated = store.get_run(run_id)
            return {
                "files_scanned": wb["files_scanned"],
                "findings_added": len(wb.get("findings") or []),
                "checklist_totals": (updated.get("checklist") or {}).get("totals") or {},
                "npm_audit": wb.get("npm_audit"),
                "tools_available": wb.get("tools_available"),
            }
        finally:
            store.close()

    @app.post("/api/services/launch")
    def launch_services(req: LaunchServicesRequest) -> dict[str, Any]:
        from firecracker.launcher import ensure_browser_ready, ensure_burp_ready, ensure_ollama_ready

        logs: list[str] = []
        out: dict[str, Any] = {"logs": logs}
        if req.ollama:
            out["ollama"] = ensure_ollama_ready(
                LlmConfig(provider="ollama", base_url=ollama_url),
                emit=logs.append,
                wait_seconds=25,
            )
        if req.burp:
            out["burp"] = ensure_burp_ready(
                BurpConfig(enabled=True, proxy_url=burp_proxy_url, mcp_sse_url=burp_mcp_url),
                emit=logs.append,
                wait_seconds=60,
            )
        out["browser"] = ensure_browser_ready(
            BrowserConfig(backend=req.browser_backend, browse_bin=browse_bin, playwright_bin=playwright_bin),
            emit=logs.append,
            wait_seconds=30,
        )
        return out

    @app.get("/api/skills")
    def list_skills_api() -> list[dict[str, Any]]:
        return [s.to_summary() for s in load_skills()]

    @app.get("/api/skills/{skill_id}")
    def get_skill_api(skill_id: str) -> dict[str, Any]:
        skill = get_skill_by_id(skill_id)
        if not skill:
            raise HTTPException(status_code=404, detail="Skill not found.")
        return {**skill.to_summary(), "body": skill.body}

    return app
