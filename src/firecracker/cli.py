"""Simple Click + Rich CLI for Fire Cracker."""

from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table

from firecracker.browser import check_opencode_browse_status
from firecracker.burp import check_tcp_port
from firecracker.config import load_scope_config, write_default_scope
from firecracker.llm import LlmClient, list_ollama_models
from firecracker.orchestrator import Orchestrator
from firecracker.reporter import generate_reports
from firecracker.scorecard import compute_scorecard
from firecracker.store import EvidenceStore

console = Console()


@click.group()
def main() -> None:
    """Fire Cracker — Authorized passive web security assessment & reporting."""


@main.command()
@click.option("--ollama-url", default="http://127.0.0.1:11434", show_default=True)
@click.option("--burp-proxy", default="http://127.0.0.1:8080", show_default=True)
@click.option("--burp-mcp", default="http://127.0.0.1:9876", show_default=True)
@click.option("--browse-bin", default="/Users/bipin/.local/bin/browse", show_default=True)
@click.option("--playwright-bin", default="/opt/homebrew/bin/playwright-mcp", show_default=True)
def doctor(
    ollama_url: str,
    burp_proxy: str,
    burp_mcp: str,
    browse_bin: str,
    playwright_bin: str,
) -> None:
    """Check local dependencies: Burp Suite, Ollama, Playwright MCP, and OpenCode browse."""
    table = Table(title="Fire Cracker Environment Check")
    table.add_column("Component", style="bold")
    table.add_column("Status")
    table.add_column("Details")

    # Burp Proxy
    proxy_up = check_tcp_port(burp_proxy)
    table.add_row(
        "Burp Proxy",
        "[green]READY[/green]" if proxy_up else "[yellow]OFFLINE[/yellow]",
        burp_proxy if proxy_up else f"Not listening at {burp_proxy}. Open Burp Suite.",
    )
    # Burp MCP
    mcp_up = check_tcp_port(burp_mcp)
    table.add_row(
        "Burp MCP SSE",
        "[green]READY[/green]" if mcp_up else "[yellow]OFFLINE[/yellow]",
        burp_mcp if mcp_up else f"Not listening at {burp_mcp}. Enable MCP tab in Burp.",
    )
    # Ollama
    try:
        models = list_ollama_models(ollama_url)
        if models:
            desc = ", ".join(
                f"{m.name} (caps={m.capabilities or ['?']}, ctx={m.context_length or '?'})"
                for m in models[:4]
            )
            table.add_row("Ollama", "[green]READY[/green]", desc)
        else:
            table.add_row("Ollama", "[yellow]NO MODELS[/yellow]", "Run `ollama pull <model>`.")
    except Exception as exc:
        table.add_row("Ollama", "[red]OFFLINE[/red]", str(exc)[:120])

    # Playwright MCP
    pw_ok = Path(playwright_bin).exists()
    table.add_row(
        "Playwright MCP",
        "[green]FOUND[/green]" if pw_ok else "[red]MISSING[/red]",
        playwright_bin,
    )

    # OpenCode browse
    browse_status = check_opencode_browse_status(browse_bin)
    if browse_status.get("connected"):
        table.add_row("OpenCode browse", "[green]CONNECTED[/green]", "Real browser relay ready.")
    else:
        state = browse_status.get("pairingState") or "offline"
        hint = browse_status.get("nextStep") or browse_status.get("error") or state
        table.add_row("OpenCode browse", f"[yellow]{state.upper()}[/yellow]", str(hint)[:120])

    # External defensive audit tools (optional; auto-used when installed)
    import shutil

    missing_tools: list[str] = []
    for tool_name, hint in (
        ("nmap", "service discovery"),
        ("openssl", "TLS inspection"),
        ("npm", "npm audit SCA"),
        ("semgrep", "SAST code review (W.12)"),
        ("trivy", "SCA/container/IaC (O.03, S.03)"),
        ("gitleaks", "secret scanning (W.01, W.02)"),
        ("pip-audit", "Python dep audit (O.02)"),
        ("testssl.sh", "TLS cipher audit (H.07)"),
    ):
        found = shutil.which(tool_name) or (tool_name == "testssl.sh" and shutil.which("testssl"))
        if found:
            table.add_row(f"Tool: {tool_name}", "[green]FOUND[/green]", f"{found} — {hint}")
        else:
            table.add_row(f"Tool: {tool_name}", "[yellow]MISSING[/yellow]", f"Optional: {hint}")
            if tool_name in {"semgrep", "trivy", "gitleaks", "pip-audit", "testssl.sh"}:
                missing_tools.append("testssl" if tool_name == "testssl.sh" else tool_name)

    console.print(table)
    if missing_tools:
        brew_pkgs = [p for p in missing_tools if p != "pip-audit"]
        if brew_pkgs:
            console.print(
                f"\n[dim]Install optional defensive tools with:[/dim] brew install {' '.join(brew_pkgs)}"
            )
        if "pip-audit" in missing_tools:
            console.print(
                "[dim]Install pip-audit with:[/dim] python3 -m pip install pip-audit"
            )


@main.command()
@click.option("--target", required=True, help="Authorized target URL (e.g. https://example.com)")
@click.option("--auth-ref", required=True, help="Written authorization / owned asset reference")
@click.option("--out", default="scope.yaml", show_default=True, help="Output YAML path")
@click.option("--days", default=30, show_default=True, help="Authorization window length in days")
@click.option(
    "--backend",
    type=click.Choice(["playwright", "opencode_browse", "auto"]),
    default="playwright",
    show_default=True,
)
@click.option("--model", default=None, help="Pin Ollama model name (optional)")
@click.option("--no-burp", is_flag=True, help="Disable Burp integration in generated scope.yaml")
def init(
    target: str,
    auth_ref: str,
    out: str,
    days: int,
    backend: str,
    model: Optional[str],
    no_burp: bool,
) -> None:
    """Create a validated scope.yaml configuration for an authorized target."""
    today = date.today()
    end = today + timedelta(days=max(1, days))
    path = write_default_scope(
        out,
        target_url=target,
        authorization_ref=auth_ref,
        start_date=today.isoformat(),
        end_date=end.isoformat(),
        backend=backend,
        model=model,
        burp_enabled=not no_burp,
    )
    console.print(f"[green]Created scope config:[/green] {path}")


@main.command()
@click.argument("scope_file", type=click.Path(exists=True, dir_okay=False))
@click.option("--no-burp", is_flag=True, help="Run browser-only without Burp MCP")
@click.option("--no-llm", is_flag=True, help="Run deterministic passive crawl without LLM")
@click.option(
    "--browser",
    "browser_override",
    type=click.Choice(["playwright", "opencode_browse", "auto"]),
    default=None,
    help="Override browser backend",
)
@click.option("--model", default=None, help="Override Ollama/OpenRouter model")
@click.option("--max-pages", type=int, default=None, help="Override budget.max_pages")
@click.option("--max-steps", type=int, default=None, help="Override budget.max_steps")
@click.option("--headed", is_flag=True, help="Show browser window (Playwright)")
@click.option(
    "--ignore-https-errors",
    is_flag=True,
    help="Ignore TLS issuer errors (useful when routing isolated Playwright through Burp)",
)
@click.option(
    "--source-dir",
    type=click.Path(exists=True, file_okay=False),
    default=None,
    help="Optional local project directory for defensive white-box static checks",
)
@click.option(
    "--skill",
    "skills_override",
    multiple=True,
    help="Pin defensive skill ID(s) (repeatable, max 5). Default auto-selects by stack.",
)
@click.option(
    "--no-auto-launch",
    is_flag=True,
    help="Do not automatically open Burp Suite, Ollama, or the paired browser if closed",
)
def scan(
    scope_file: str,
    no_burp: bool,
    no_llm: bool,
    browser_override: Optional[str],
    model: Optional[str],
    max_pages: Optional[int],
    max_steps: Optional[int],
    headed: bool,
    ignore_https_errors: bool,
    source_dir: Optional[str],
    skills_override: tuple[str, ...],
    no_auto_launch: bool,
) -> None:
    """Run an authorized passive assessment and generate human-style + bug bounty reports."""
    cfg = load_scope_config(scope_file)
    if no_burp:
        cfg.burp.enabled = False
    if browser_override:
        cfg.browser.backend = browser_override  # type: ignore[assignment]
    if model:
        cfg.llm.model = model
    if max_pages is not None:
        cfg.budget.max_pages = max_pages
    if max_steps is not None:
        cfg.budget.max_steps = max_steps
    if headed:
        cfg.browser.headless = False
    if ignore_https_errors:
        cfg.browser.ignore_https_errors = True
    if source_dir:
        cfg.source_dir = source_dir
    if skills_override:
        cfg.skills = list(skills_override)[:5]
    if no_auto_launch:
        cfg.auto_launch = False

    orch = Orchestrator(cfg, status_cb=lambda m: console.print(f"[cyan]•[/cyan] {m}"), use_llm=not no_llm)
    result = orch.run()
    rep = result["reports"]
    console.print("\n[bold green]Assessment complete[/bold green]")
    console.print(f"Run ID:            {result['run_id']}")
    console.print(f"Total findings:    {rep['total_findings']}")
    console.print(f"Assessment report: {rep['assessment_report']}")
    console.print(f"Checklist matrix:  {rep['checklist_matrix']}")
    console.print(f"Bug bounty dir:    {Path(rep['output_dir']) / 'bug_bounty_reports'}")
    console.print(f"JSON summary:      {rep['summary_json']}")


@main.command()
@click.option("--db", default="evidence/firecracker.db", show_default=True)
@click.option("--limit", default=20, show_default=True)
def runs(db: str, limit: int) -> None:
    """List saved assessment runs from SQLite."""
    store = EvidenceStore(db)
    try:
        items = store.list_runs(limit=limit)
    finally:
        store.close()
    table = Table(title="Saved Runs")
    table.add_column("Run ID")
    table.add_column("Status")
    table.add_column("Target")
    table.add_column("Backend")
    table.add_column("Started")
    for r in items:
        table.add_row(r["id"], r["status"], r["target_url"], r["browser_backend"], r["started_at"][:19])
    console.print(table)


@main.command()
@click.argument("run_id")
@click.option("--db", default="evidence/firecracker.db", show_default=True)
@click.option("--reports-dir", default="reports", show_default=True)
@click.option("--use-llm", is_flag=True, help="Use Ollama/OpenRouter to draft executive summary")
def report(run_id: str, db: str, reports_dir: str, use_llm: bool) -> None:
    """Regenerate Markdown and bug bounty reports offline from SQLite."""
    store = EvidenceStore(db)
    try:
        llm = None
        if use_llm:
            run = store.get_run(run_id)
            if run and run.get("scope", {}).get("llm"):
                from firecracker.config import LlmConfig

                llm = LlmClient(LlmConfig.model_validate(run["scope"]["llm"]))
        artifacts = generate_reports(store, run_id, reports_dir=reports_dir, llm=llm)
    finally:
        store.close()
    console.print(json.dumps(artifacts, indent=2))


@main.command()
@click.argument("run_id")
@click.option("--baseline", required=True, type=click.Path(exists=True, dir_okay=False))
@click.option("--db", default="evidence/firecracker.db", show_default=True)
def scorecard(run_id: str, baseline: str, db: str) -> None:
    """Compare run findings against an expected baseline JSON."""
    store = EvidenceStore(db)
    try:
        result = compute_scorecard(store, run_id, baseline)
    finally:
        store.close()
    console.print(json.dumps(result, indent=2))


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind host (keep 127.0.0.1 for local-only access)")
@click.option("--port", default=8765, type=int, show_default=True)
@click.option("--db", default="evidence/firecracker.db", show_default=True)
@click.option("--evidence-dir", default="evidence", show_default=True)
@click.option("--reports-dir", default="reports", show_default=True)
@click.option("--ollama-url", default="http://127.0.0.1:11434", show_default=True)
@click.option("--burp-proxy", default="http://127.0.0.1:8080", show_default=True)
@click.option("--burp-mcp", default="http://127.0.0.1:9876", show_default=True)
@click.option("--no-open", is_flag=True, help="Do not open the browser automatically")
def ui(
    host: str,
    port: int,
    db: str,
    evidence_dir: str,
    reports_dir: str,
    ollama_url: str,
    burp_proxy: str,
    burp_mcp: str,
    no_open: bool,
) -> None:
    """Launch the local Fire Cracker web UI to add target URLs, choose AI models, and view reports."""
    import threading
    import webbrowser
    import uvicorn

    from firecracker.web import create_app

    app = create_app(
        db_path=db,
        evidence_dir=evidence_dir,
        reports_dir=reports_dir,
        ollama_url=ollama_url,
        burp_proxy_url=burp_proxy,
        burp_mcp_url=burp_mcp,
    )
    url = f"http://{host}:{port}"
    console.print(f"[bold green]Fire Cracker UI running at[/bold green] {url}")
    if not no_open:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host=host, port=port, log_level="warning")


@main.command()
@click.argument("source_dir", type=click.Path(exists=True, file_okay=False))
@click.option("--no-npm-audit", is_flag=True, help="Skip optional npm audit check")
def whitebox(source_dir: str, no_npm_audit: bool) -> None:
    """Run a local defensive source/config/IaC static audit (Categories F, O, S, T, W)."""
    from firecracker.whitebox import run_whitebox_audit

    result = run_whitebox_audit(source_dir, run_npm_audit=not no_npm_audit)
    console.print(
        json.dumps(
            {
                "source_dir": result["source_dir"],
                "files_scanned": result["files_scanned"],
                "findings_count": len(result["findings"]),
                "checklist_items_evaluated": len(result["item_evaluations"]),
                "npm_audit": result["npm_audit"],
                "tools_available": result["tools_available"],
            },
            indent=2,
        )
    )


@main.command()
def skills() -> None:
    """List available defensive Strix-style skill playbooks."""
    from firecracker.skills_loader import load_skills

    table = Table(title="Fire Cracker Defensive Skills")
    table.add_column("ID", style="bold")
    table.add_column("Category")
    table.add_column("Name")
    table.add_column("Checklist IDs")
    for s in load_skills():
        table.add_row(s.id, s.category, s.name, ", ".join(s.checklist_ids[:8]))
    console.print(table)


@main.command("ensure-services")
@click.option("--burp/--no-burp", default=True, show_default=True)
@click.option("--ollama/--no-ollama", default=True, show_default=True)
@click.option(
    "--browser",
    "browser_backend",
    type=click.Choice(["playwright", "opencode_browse", "auto"]),
    default="opencode_browse",
    show_default=True,
)
@click.option("--burp-wait", default=90, type=int, show_default=True)
@click.option("--browser-wait", default=45, type=int, show_default=True)
def ensure_services_cmd(
    burp: bool,
    ollama: bool,
    browser_backend: str,
    burp_wait: int,
    browser_wait: int,
) -> None:
    """Automatically open Burp Suite, Ollama, and the paired browser if not already running."""
    from firecracker.config import BrowserConfig, BurpConfig, LlmConfig
    from firecracker.launcher import ensure_browser_ready, ensure_burp_ready, ensure_ollama_ready

    emit = lambda msg: console.print(f"[cyan]•[/cyan] {msg}")
    results = {}
    if ollama:
        results["ollama"] = ensure_ollama_ready(LlmConfig(), emit=emit)
    if burp:
        results["burp"] = ensure_burp_ready(BurpConfig(), emit=emit, wait_seconds=burp_wait)
    results["browser"] = ensure_browser_ready(
        BrowserConfig(backend=browser_backend),  # type: ignore[arg-type]
        emit=emit,
        wait_seconds=browser_wait,
    )
    console.print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
