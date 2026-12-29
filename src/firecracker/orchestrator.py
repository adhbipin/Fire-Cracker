"""Passive, authorized web assessment orchestrator connecting Browser, Burp, Ollama, and SQLite."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from firecracker.browser import BrowserBackend, PageObservation, create_browser_backend
from firecracker.burp import BurpHistoryEntry, BurpMcpClient
from firecracker.checklist import evaluate_checklist
from firecracker.config import ScopeConfig
from firecracker.launcher import ensure_browser_ready, ensure_burp_ready, ensure_ollama_ready
from firecracker.llm import LlmClient, LlmError
from firecracker.mcp_client import McpError
from firecracker.passive import (
    analyze_pages_for_browser_security,
    analyze_pages_for_forms,
    analyze_transactions,
    findings_from_tls,
)
from firecracker.recon import findings_from_recon, run_safe_recon
from firecracker.reporter import generate_reports
from firecracker.skills_loader import format_skills_for_prompt, select_relevant_skills
from firecracker.whitebox import run_whitebox_audit
from firecracker.scope import (
    RateLimiter,
    ScopeGate,
    ScopeViolationError,
    SecretRedactor,
    is_blocked_auto_click,
    is_state_changing_label,
)
from firecracker.store import EvidenceStore
from firecracker.tls_check import inspect_tls_and_redirect


SYSTEM_PROMPT = """You are Fire Cracker, an authorized passive web security assessment planner.
Your job is strictly read-only site mapping, safe UI exploration, passive triage, and observation logging.
Rules:
- Only choose URLs from the authorized target host(s).
- Do NOT create accounts, submit arbitrary forms, generate exploit payloads, or attempt destructive/state-changing actions (no delete, logout, purchase, reset, send, signup/register).
- You may use `click` or `hover` ONLY on safe navigation links, menus, tabs, or non-mutating UI controls using the exact element target/ref shown in the snapshot.
- Prefer exploring unvisited in-scope links to maximize coverage (about, docs, login view inspection, API views, settings).
- You may record a passive observation (`record_finding`) ONLY when grounded in the page snapshot or passive findings shown.
- Respond with ONE JSON object with keys:
  - "thought": concise explanation of why you picked this step
  - "action": one of "navigate", "click", "hover", "go_back", "screenshot", "record_finding", "finish"
  - optional "url": in-scope URL for "navigate"
  - optional "target" and "description": exact element ref/selector and label for "click" or "hover"
  - optional "title", "severity" (info|low|medium|high|critical), "confidence" (tentative|firm), "category", "cwe", "impact", "remediation", "summary" for "record_finding" or "finish".
"""


def _normalize_url(url: str) -> str:
    parsed = urlparse(url.strip())
    return parsed._replace(fragment="").geturl()


def _truncate_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... [truncated]"


class Orchestrator:
    """Coordinates authorized read-only crawling, Burp passive capture, LLM planning, and reporting."""

    def __init__(
        self,
        config: ScopeConfig,
        *,
        status_cb: Optional[Callable[[str], None]] = None,
        use_llm: bool = True,
    ) -> None:
        self.config = config
        self.scope_gate = ScopeGate(config)
        self.rate_limiter = RateLimiter(config.rate_limit.max_requests_per_second)
        self.redactor = SecretRedactor()
        self.store = EvidenceStore(config.storage.db_path)
        self.status_cb = status_cb or (lambda msg: None)
        self.use_llm = use_llm
        self.llm: Optional[LlmClient] = LlmClient(config.llm) if use_llm else None
        self.screenshots_dir = Path(config.storage.evidence_dir) / "screenshots"

    def _emit(self, message: str) -> None:
        self.status_cb(message)

    def _sync_burp_history(
        self,
        run_id: str,
        burp: BurpMcpClient,
        *,
        max_items: int = 200,
    ) -> int:
        import re

        inserted = 0
        target_host = urlparse(self.config.target_url).hostname or ""
        host_regex = re.escape(target_host) if target_host else None
        try:
            entries = burp.fetch_history(regex=host_regex, max_items=max_items)
        except McpError as exc:
            self.store.log_audit(
                run_id,
                step=None,
                actor="burp",
                action="fetch_history",
                allowed=False,
                reason=str(exc),
            )
            self._emit(f"[warn] Burp history read skipped: {exc}")
            return 0
        for entry in entries:
            if self._store_burp_entry(run_id, entry):
                inserted += 1
        return inserted

    def _store_burp_entry(self, run_id: str, entry: BurpHistoryEntry) -> bool:
        req_red = self.redactor.redact_http_headers(entry.request_raw)
        resp_red = self.redactor.redact_http_headers(entry.response_raw)
        before = len(self.store.get_http_transactions(run_id))
        self.store.record_http_transaction(
            run_id,
            source="burp_proxy",
            method=entry.method,
            url=self.redactor.redact_text(entry.url),
            host=entry.host,
            port=entry.port,
            status_code=entry.status_code,
            request_redacted=req_red,
            response_redacted=resp_red,
            content_type=entry.content_type,
            dedup_key=entry.dedup_key,
        )
        after = len(self.store.get_http_transactions(run_id))
        return after > before

    def _ingest_burp_pro_issues(self, run_id: str, burp: BurpMcpClient) -> int:
        if burp.edition != "professional":
            return 0
        count = 0
        try:
            issues = burp.fetch_scanner_issues(max_items=100)
        except McpError as exc:
            self._emit(f"[warn] Could not read Burp Pro scanner issues: {exc}")
            return 0
        for issue in issues:
            name = str(issue.get("name") or issue.get("title") or "Burp Scanner Issue")
            base_url = str(issue.get("baseUrl") or issue.get("url") or self.config.target_url)
            if not self.scope_gate.is_host_allowed(urlparse(base_url).hostname or ""):
                continue
            sev = str(issue.get("severity") or "info").lower()
            if sev not in {"critical", "high", "medium", "low", "info"}:
                sev = "info"
            conf = str(issue.get("confidence") or "tentative").lower()
            if conf not in {"certain", "firm", "tentative"}:
                conf = "tentative"
            detail = self.redactor.redact_text(str(issue.get("detail") or issue.get("issueDetail") or name))
            remediation = self.redactor.redact_text(
                str(issue.get("remediation") or "Review and remediate per Burp Suite guidance.")
            )
            fp = hashlib.sha256(f"burp_pro|{name}|{base_url}".encode("utf-8")).hexdigest()[:20]
            _, inserted = self.store.record_finding(
                run_id,
                source="burp_pro_scanner",
                fingerprint=fp,
                title=name,
                severity=sev,
                confidence=conf,
                category="burp-scanner",
                endpoint=base_url,
                method="GET",
                description=detail,
                impact="Reported by Burp Suite Professional scanner; confirm exploitability and business impact manually.",
                reproduction_steps=[
                    f"Open `{base_url}` in Burp Suite Pro Dashboard / Issue list.",
                    f"Review the captured evidence for '{name}'.",
                ],
                remediation=remediation,
                raw_metadata=self.redactor.redact_obj(issue),
            )
            if inserted:
                count += 1
        return count

    def _run_passive_analyzers(
        self,
        run_id: str,
        tls_info: Optional[dict[str, Any]] = None,
        recon_info: Optional[dict[str, Any]] = None,
    ) -> int:
        txs = self.store.get_http_transactions(run_id)
        pages = self.store.get_pages(run_id)
        candidates = (
            analyze_transactions(txs)
            + analyze_pages_for_forms(pages)
            + analyze_pages_for_browser_security(pages)
            + findings_from_tls(tls_info)
            + (findings_from_recon(self.config.target_url, recon_info) if recon_info else [])
        )
        inserted_total = 0
        for f in candidates:
            _, inserted = self.store.record_finding(
                run_id,
                source="passive_analyzer",
                fingerprint=f.fingerprint,
                title=f.title,
                severity=f.severity,
                confidence=f.confidence,
                category=f.category,
                cwe=f.cwe,
                cvss_estimate=f.cvss_estimate,
                endpoint=f.endpoint,
                method=f.method,
                description=f.description,
                impact=f.impact,
                reproduction_steps=f.reproduction_steps,
                remediation=f.remediation,
                evidence_tx_ids=f.evidence_tx_ids,
                evidence_screenshots=f.evidence_screenshots,
                evidence_excerpt=self.redactor.redact_text(f.evidence_excerpt),
                raw_metadata=f.raw_metadata,
            )
            if inserted:
                inserted_total += 1
        return inserted_total

    def _maybe_perform_login(self, run_id: str, browser: BrowserBackend) -> bool:
        """Performs a single authorized login ONLY when auth.enabled and env creds are provided."""
        import os

        auth = self.config.auth
        if not auth.enabled:
            return False
        user = os.environ.get(auth.username_env, "")
        password = os.environ.get(auth.password_env, "")
        if not user or not password:
            self._emit(
                f"[warn] Auth enabled but {auth.username_env}/{auth.password_env} env vars are unset; continuing unauthenticated."
            )
            return False
        self.redactor.add_secret(password)
        login_url = auth.login_url or self.config.target_url
        try:
            self.scope_gate.enforce_url(login_url, context="auth.login")
            self._emit(f"Performing single authorized login at {login_url} (credentials redacted)...")
            browser.navigate(login_url)
            user_sel = auth.username_selector or 'input[type="email"], input[name*="user" i], input[name*="email" i]'
            pw_sel = auth.password_selector or 'input[type="password"]'
            browser.type_text(user_sel, user, submit=False, description="login username")
            browser.type_text(pw_sel, password, submit=not bool(auth.submit_selector), description="login password")
            if auth.submit_selector:
                browser.click(auth.submit_selector, description="login submit")
            time.sleep(1.0)
            self.store.log_audit(
                run_id,
                step=0,
                actor="auth",
                action="login",
                target=login_url,
                allowed=True,
                reason="Single authorized test-account login completed (secret redacted).",
            )
            return True
        except (McpError, ScopeViolationError, RuntimeError) as exc:
            self.store.log_audit(
                run_id,
                step=0,
                actor="auth",
                action="login",
                target=login_url,
                allowed=False,
                reason=str(exc),
            )
            self._emit(f"[warn] Authorized login skipped: {exc}")
            return False

    def _verify_burp_capture(
        self, run_id: str, browser: BrowserBackend, burp: BurpMcpClient
    ) -> tuple[bool, Optional[PageObservation]]:
        marker = "fc-check-" + secrets.token_hex(4)
        sep = "&" if "?" in self.config.target_url else "?"
        probe_url = f"{self.config.target_url}{sep}_fc_probe={marker}"
        self.rate_limiter.acquire()
        try:
            probe_obs = browser.navigate(probe_url)
            matches = burp.fetch_history_contains(marker, count=2)
            ok = any(marker in m.url or marker in m.request_raw for m in matches)
            self.store.log_audit(
                run_id,
                step=0,
                actor="preflight",
                action="verify_burp_capture",
                target=self.config.target_url,
                allowed=ok,
                reason="Matched browser marker in Burp Proxy history"
                if ok
                else "Marker not found in Burp Proxy history (check Intercept / proxy / approval)",
            )
            return ok, probe_obs
        except (McpError, ScopeViolationError, RuntimeError) as exc:
            self.store.log_audit(
                run_id,
                step=0,
                actor="preflight",
                action="verify_burp_capture",
                target=self.config.target_url,
                allowed=False,
                reason=str(exc),
            )
            return False, None

    def _record_page_obs(
        self, run_id: str, obs: PageObservation, screenshot_path: Optional[str] = None
    ) -> None:
        self.store.record_page(
            run_id,
            url=self.redactor.redact_text(obs.url),
            title=self.redactor.redact_text(obs.title),
            snapshot_text=self.redactor.redact_text(_truncate_text(obs.snapshot, 6000)),
            screenshot_path=screenshot_path,
            links=[self.redactor.redact_text(u) for u in obs.links[:100]],
            forms=self.redactor.redact_obj(obs.forms[:30]),
            console_errors=[self.redactor.redact_text(e) for e in obs.console_errors[:20]],
            extra_meta={
                "storage_keys": obs.storage_keys,
                "external_scripts": obs.external_scripts[:40],
                "js_libraries": obs.js_libraries[:20],
                "ws_references": obs.ws_references[:15],
            },
        )

    def _build_planner_prompt(
        self,
        obs: PageObservation,
        visited: set[str],
        queue_urls: list[str],
        findings: list[dict[str, Any]],
        step: int,
        skills_text: str = "",
    ) -> str:
        budget = self.config.llm.context_chars_budget
        unvisited = [u for u in queue_urls if u not in visited][:25]
        findings_brief = [
            f"- [{f['severity'].upper()}] {f['title']} ({f['endpoint']})"
            for f in findings[:12]
        ]
        snapshot_budget = max(1000, budget - 4400 - len(skills_text))
        prompt = (
            f"Step {step}/{self.config.budget.max_steps}\n"
            f"Authorized hosts: {self.config.authorized_hosts}\n"
            f"Current URL: {obs.url}\n"
            f"Title: {obs.title}\n"
            f"Visited count: {len(visited)}/{self.config.budget.max_pages}\n"
            f"Forms discovered on page: {len(obs.forms)}\n"
            f"Console errors: {obs.console_errors[:5]}\n\n"
            + (skills_text + "\n\n" if skills_text else "")
            + f"Unvisited in-scope URLs:\n"
            + ("\n".join(f"- {u}" for u in unvisited) if unvisited else "- (none remaining)")
            + "\n\nCurrent passive findings:\n"
            + ("\n".join(findings_brief) if findings_brief else "- (none yet)")
            + "\n\nPage snapshot (trimmed):\n"
            + _truncate_text(self.redactor.redact_text(obs.snapshot), snapshot_budget)
            + "\n\nChoose the single best next read-only action as JSON."
        )
        return prompt

    def run(self) -> dict[str, Any]:
        # Enforce authorization window before creating any network connections
        self.scope_gate.check_window()

        if self.config.auto_launch:
            if self.llm is not None and self.config.llm.provider == "ollama":
                ensure_ollama_ready(self.config.llm, emit=self._emit)
            if self.config.burp.enabled:
                ensure_burp_ready(self.config.burp, emit=self._emit)
            if self.config.browser.backend in {"opencode_browse", "auto"}:
                ensure_browser_ready(self.config.browser, emit=self._emit)

        resolved_model = self.config.llm.model
        if self.llm is not None:
            try:
                self.llm.resolve()
                resolved_model = self.llm.model
                self._emit(
                    f"LLM ready: {self.config.llm.provider}/{resolved_model} "
                    f"(native_tools={self.llm.supports_native_tools})"
                )
            except LlmError as exc:
                self._emit(f"[warn] LLM unavailable ({exc}); continuing with deterministic crawl + reporting.")
                self.llm = None

        run_id = self.store.create_run(
            target_url=self.config.target_url,
            authorized_hosts=self.config.authorized_hosts,
            authorization_ref=self.config.authorization_ref,
            mode="passive",
            browser_backend=self.config.browser.backend,
            burp_enabled=self.config.burp.enabled,
            llm_provider=self.config.llm.provider,
            llm_model=resolved_model,
            scope_dict=self.config.model_dump(),
        )
        run_shots_dir = self.screenshots_dir / run_id
        run_shots_dir.mkdir(parents=True, exist_ok=True)
        stats = {"steps": 0, "blocked_out_of_scope": 0, "errors": 0, "burp_capture_verified": False}
        start_time = time.monotonic()

        burp: Optional[BurpMcpClient] = None
        browser: Optional[BrowserBackend] = None

        try:
            # Direct read-only TLS & HTTP->HTTPS redirect check (Category H)
            self._emit("Inspecting TLS certificate and HTTP->HTTPS redirect...")
            tls_info: Optional[dict[str, Any]] = None
            try:
                tls_assessment = inspect_tls_and_redirect(self.config.target_url, self.scope_gate)
                tls_info = tls_assessment.to_dict()
                self.store.update_run(run_id, tls_info=tls_info)
                self.store.log_audit(
                    run_id,
                    step=0,
                    actor="tls_check",
                    action="inspect_tls_and_redirect",
                    target=self.config.target_url,
                    allowed=True,
                    output_text=f"cert_valid={tls_info['cert_valid']}, proto={tls_info['negotiated_protocol']}, redirect={tls_info['http_redirects_to_https']}",
                )
            except (ScopeViolationError, OSError) as exc:
                self._emit(f"[warn] TLS inspection skipped: {exc}")
                self.store.log_audit(
                    run_id,
                    step=0,
                    actor="tls_check",
                    action="inspect_tls_and_redirect",
                    target=self.config.target_url,
                    allowed=False,
                    reason=str(exc),
                )

            # Safe read-only public metadata recon (DNS, robots.txt, sitemap.xml, security.txt, OPTIONS, custom 404)
            self._emit("Running safe public metadata & DNS recon...")
            recon_info: Optional[dict[str, Any]] = None
            try:
                recon_info = run_safe_recon(self.config.target_url, self.scope_gate)
                stats["recon"] = recon_info
                self.store.log_audit(
                    run_id,
                    step=0,
                    actor="recon",
                    action="run_safe_recon",
                    target=self.config.target_url,
                    allowed=True,
                    output_text=f"dns={len(recon_info.get('dns_ips') or [])}, sitemap={len(recon_info.get('sitemap_urls') or [])}, 404={recon_info.get('custom_404_status')}, options={recon_info.get('options_allow')}",
                )
            except (ScopeViolationError, OSError) as exc:
                self._emit(f"[warn] Safe recon skipped: {exc}")

            if self.config.burp.enabled:
                self._emit(f"Connecting to Burp MCP at {self.config.burp.mcp_sse_url}...")
                burp = BurpMcpClient(self.config.burp, self.scope_gate)
                burp.start()
                self.store.update_run(run_id, burp_edition=burp.edition)
                self._emit(f"Burp connected (edition={burp.edition}).")

            browser = create_browser_backend(
                self.config.browser,
                self.scope_gate,
                burp_enabled=self.config.burp.enabled,
                proxy_url=self.config.burp.proxy_url,
                output_dir=run_shots_dir,
                read_only=True,
            )
            self._emit(f"Starting browser backend '{browser.name}'...")
            browser.start()
            self.store.update_run(run_id, burp_edition=burp.edition if burp else None)

            probe_obs: Optional[PageObservation] = None
            if burp is not None and self.config.burp.verify_proxy_capture:
                ok, probe_obs = self._verify_burp_capture(run_id, browser, burp)
                stats["burp_capture_verified"] = ok
                if ok:
                    self._emit("Burp proxy capture verified (browser marker seen in Proxy history).")
                else:
                    self._emit(
                        "[warn] Browser marker was not observed in Burp Proxy history. "
                        "Verify Intercept is OFF, proxy is 127.0.0.1:8080, and history reads are approved."
                    )

            visited: set[str] = set()
            frontier: deque[str] = deque([_normalize_url(self.config.target_url)])
            idle_steps = 0

            def enqueue_links(links: list[str]) -> None:
                for raw_link in links:
                    norm = _normalize_url(raw_link)
                    if norm in visited or norm in frontier:
                        continue
                    try:
                        self.scope_gate.enforce_url(norm, context="link_discovery")
                    except ScopeViolationError:
                        stats["blocked_out_of_scope"] += 1
                        continue
                    if is_state_changing_label(urlparse(norm).path):
                        self.store.log_audit(
                            run_id,
                            step=stats["steps"],
                            actor="orchestrator",
                            action="skip_state_changing_link",
                            target=norm,
                            allowed=False,
                            reason="Skipped potentially state-changing URL in passive read-only mode",
                        )
                        continue
                    frontier.append(norm)

            if recon_info and recon_info.get("sitemap_urls"):
                enqueue_links(recon_info["sitemap_urls"])

            # Initial landing navigation (reuse preflight probe observation to avoid aborting/reloading SPA module scripts through Burp)
            initial_url = frontier.popleft()
            if probe_obs is not None:
                self._emit(f"Reusing loaded landing page: {initial_url}")
                obs = probe_obs
                obs.url = initial_url
                if not obs.links and not obs.forms:
                    time.sleep(1.5)
                    try:
                        refreshed = browser.observe(initial_url)
                        refreshed.url = initial_url
                        obs = refreshed
                    except (McpError, RuntimeError):
                        pass
            else:
                self.rate_limiter.acquire()
                self._emit(f"Visiting landing page: {initial_url}")
                obs = browser.navigate(initial_url)
                if not obs.links and not obs.forms:
                    # Give client-rendered SPAs (React/Next/Vercel) a brief moment to hydrate DOM
                    time.sleep(1.5)
                    try:
                        obs = browser.observe(obs.url)
                    except (McpError, RuntimeError):
                        pass
            visited.add(_normalize_url(obs.url))
            visited.add(initial_url)
            shot = browser.screenshot(run_shots_dir / "page-001.png")
            self._record_page_obs(run_id, obs, shot)
            enqueue_links(obs.links)
            self.store.log_audit(
                run_id,
                step=1,
                actor="browser",
                action="navigate",
                target=obs.url,
                allowed=True,
                output_text=f"title={obs.title!r}, links={len(obs.links)}, forms={len(obs.forms)}",
            )
            stats["steps"] = 1

            if self.config.auth.enabled:
                self._maybe_perform_login(run_id, browser)
                obs = browser.observe(obs.url)

            if burp is not None:
                self._sync_burp_history(run_id, burp)
                self._ingest_burp_pro_issues(run_id, burp)
            self._run_passive_analyzers(run_id, tls_info=tls_info)

            # Reasoning & passive exploration loop
            while stats["steps"] < self.config.budget.max_steps:
                if time.monotonic() - start_time >= self.config.budget.max_duration_seconds:
                    self.store.add_note(
                        run_id,
                        step=stats["steps"],
                        note_type="stop",
                        content="Reached max_duration_seconds budget.",
                    )
                    break
                if len(visited) >= self.config.budget.max_pages and not frontier:
                    break
                if idle_steps >= self.config.budget.stop_after_idle_steps:
                    self.store.add_note(
                        run_id,
                        step=stats["steps"],
                        note_type="stop",
                        content=f"No new pages or findings for {idle_steps} consecutive steps.",
                    )
                    break

                step = stats["steps"] + 1
                next_url: Optional[str] = None
                findings_now = self.store.get_findings(run_id)

                if self.llm is not None:
                    active_skills = select_relevant_skills(
                        target_url=self.config.target_url,
                        pages=self.store.get_pages(run_id),
                        txs=self.store.get_http_transactions(run_id),
                        findings=findings_now,
                        whitebox_enabled=bool(self.config.source_dir),
                        requested_ids=self.config.skills,
                        max_skills=5,
                    )
                    skills_text = format_skills_for_prompt(active_skills, max_chars=1600)
                    prompt = self._build_planner_prompt(
                        obs, visited, list(frontier), findings_now, step, skills_text=skills_text
                    )
                    try:
                        action, raw_llm = self.llm.decide_action(SYSTEM_PROMPT, prompt)
                        self.store.log_audit(
                            run_id,
                            step=step,
                            actor="llm",
                            action=action.action,
                            target=action.url or action.title or "",
                            input_data={"thought": action.thought},
                            output_text=self.redactor.redact_text(raw_llm[:1500]),
                            allowed=True,
                        )
                        if action.thought:
                            self.store.add_note(
                                run_id, step=step, note_type="thought", content=action.thought
                            )
                        if action.action == "finish":
                            self._emit(f"Step {step}: LLM decided to finish.")
                            break
                        elif action.action == "screenshot":
                            if not frontier:
                                self._emit(f"Step {step}: Landing page already captured and no unvisited URLs remain; finishing.")
                                break
                            browser.screenshot(run_shots_dir / f"step-{step:03d}.png")
                            stats["steps"] = step
                            idle_steps += 1
                            continue
                        elif action.action == "record_finding" and action.title:
                            fp = hashlib.sha256(
                                f"llm|{action.title}|{obs.url}".encode("utf-8")
                            ).hexdigest()[:20]
                            _, inserted = self.store.record_finding(
                                run_id,
                                source="llm_observation",
                                fingerprint=fp,
                                title=action.title,
                                severity=action.severity or "info",
                                confidence="tentative",
                                category=action.category or "manual-review",
                                cwe=action.cwe or "",
                                endpoint=obs.url,
                                method="GET",
                                description=self.redactor.redact_text(
                                    action.summary or action.thought or action.title
                                ),
                                impact=action.impact
                                or "LLM-flagged passive observation; confirm manually before reporting.",
                                reproduction_steps=action.reproduction_steps
                                or [f"Navigate to `{obs.url}` and review the observed condition."],
                                remediation=action.remediation
                                or "Verify the observation manually and apply appropriate hardening if confirmed.",
                            )
                            stats["steps"] = step
                            idle_steps = 0 if inserted else idle_steps + 1
                            continue
                        elif action.action in {"click", "hover"} and action.target:
                            label = f"{action.description or ''} {action.target}"
                            if is_blocked_auto_click(label):
                                stats["blocked_out_of_scope"] += 1
                                self.store.log_audit(
                                    run_id,
                                    step=step,
                                    actor="safety_gate",
                                    action=action.action,
                                    target=action.target,
                                    allowed=False,
                                    reason="Blocked state-changing or account-creation control in safe exploration mode.",
                                )
                                idle_steps += 1
                                continue
                            self.rate_limiter.acquire()
                            self._emit(f"Step {step}: {action.action} {action.description or action.target}")
                            try:
                                obs = (
                                    browser.click(action.target, description=action.description or "")
                                    if action.action == "click"
                                    else browser.hover(action.target, description=action.description or "")
                                )
                                stats["steps"] = step
                                visited.add(_normalize_url(obs.url))
                                self._record_page_obs(run_id, obs, None)
                                prev_f = len(frontier)
                                enqueue_links(obs.links)
                                if burp is not None:
                                    self._sync_burp_history(run_id, burp)
                                    self._ingest_burp_pro_issues(run_id, burp)
                                new_f = self._run_passive_analyzers(run_id, tls_info=tls_info, recon_info=recon_info)
                                idle_steps = 0 if (len(frontier) > prev_f or new_f > 0) else idle_steps + 1
                                continue
                            except (ScopeViolationError, McpError, RuntimeError) as exc:
                                stats["errors"] += 1
                                self.store.log_audit(
                                    run_id,
                                    step=step,
                                    actor="browser",
                                    action=action.action,
                                    target=action.target,
                                    allowed=False,
                                    reason=str(exc),
                                )
                                idle_steps += 1
                                continue
                        elif action.action == "go_back":
                            self.rate_limiter.acquire()
                            try:
                                obs = browser.go_back()
                                stats["steps"] = step
                                idle_steps += 1
                                continue
                            except (ScopeViolationError, McpError, RuntimeError):
                                idle_steps += 1
                                continue
                        elif action.action == "navigate" and action.url:
                            raw_cand = action.url.strip()
                            if raw_cand.startswith("#"):
                                raw_cand = ""
                            cand = _normalize_url(raw_cand) if raw_cand else ""
                            if cand:
                                try:
                                    self.scope_gate.enforce_url(cand, context="llm.navigate")
                                    if cand not in visited:
                                        next_url = cand
                                except ScopeViolationError as exc:
                                    stats["blocked_out_of_scope"] += 1
                                    self.store.log_audit(
                                        run_id,
                                        step=step,
                                        actor="scope_gate",
                                        action="navigate",
                                        target=cand,
                                        allowed=False,
                                        reason=str(exc),
                                    )
                    except LlmError as exc:
                        stats["errors"] += 1
                        self.store.log_audit(
                            run_id,
                            step=step,
                            actor="llm",
                            action="decide_action",
                            allowed=False,
                            reason=str(exc),
                        )

                # Deterministic frontier fallback ensures coverage even if LLM emits repeats/invalid action
                while next_url is None and frontier and len(visited) < self.config.budget.max_pages:
                    cand = frontier.popleft()
                    if cand not in visited:
                        next_url = cand

                if next_url is None:
                    self._emit("No remaining unvisited in-scope URLs.")
                    break

                stats["steps"] = step
                self.rate_limiter.acquire()
                self._emit(f"Step {step}: Visiting {next_url}")
                try:
                    obs = browser.navigate(next_url)
                except (ScopeViolationError, McpError, RuntimeError) as exc:
                    stats["errors"] += 1
                    self.store.log_audit(
                        run_id,
                        step=step,
                        actor="browser",
                        action="navigate",
                        target=next_url,
                        allowed=False,
                        reason=str(exc),
                    )
                    idle_steps += 1
                    continue

                visited.add(next_url)
                visited.add(_normalize_url(obs.url))
                shot_path = None
                if len(visited) <= 10:
                    shot_path = browser.screenshot(run_shots_dir / f"page-{len(visited):03d}.png")
                self._record_page_obs(run_id, obs, shot_path)
                prev_frontier = len(frontier)
                enqueue_links(obs.links)
                new_links = len(frontier) - prev_frontier

                new_findings = 0
                if burp is not None:
                    self._sync_burp_history(run_id, burp)
                    new_findings += self._ingest_burp_pro_issues(run_id, burp)
                new_findings += self._run_passive_analyzers(run_id)

                if new_links > 0 or new_findings > 0:
                    idle_steps = 0
                else:
                    idle_steps += 1

            # Final sync, passive sweep, and 23-category checklist evaluation
            if burp is not None:
                self._sync_burp_history(run_id, burp)
                self._ingest_burp_pro_issues(run_id, burp)
            self._run_passive_analyzers(run_id, tls_info=tls_info, recon_info=recon_info)

            # Optional local white-box static audit (categories F, O, S, T, U, W)
            whitebox_result: Optional[dict[str, Any]] = None
            if self.config.source_dir:
                self._emit(f"Running local white-box static audit on {self.config.source_dir}...")
                try:
                    whitebox_result = run_whitebox_audit(self.config.source_dir)
                    for wf in whitebox_result.get("findings") or []:
                        self.store.record_finding(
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
                    self.store.update_run(run_id, whitebox=whitebox_result)
                    self.store.log_audit(
                        run_id,
                        step=None,
                        actor="whitebox",
                        action="run_whitebox_audit",
                        target=self.config.source_dir,
                        allowed=True,
                        output_text=f"files={whitebox_result['files_scanned']}, findings={len(whitebox_result['findings'])}",
                    )
                except FileNotFoundError as exc:
                    self._emit(f"[warn] White-box audit skipped: {exc}")

            final_pages = self.store.get_pages(run_id)
            final_txs = self.store.get_http_transactions(run_id)
            final_findings = self.store.get_findings(run_id)
            overrides = self.store.get_checklist_overrides(run_id)
            checklist = evaluate_checklist(
                pages=final_pages,
                txs=final_txs,
                findings=final_findings,
                tls_info=tls_info,
                recon_info=recon_info,
                whitebox_result=whitebox_result,
                overrides=overrides,
            )

            self.store.update_run(
                run_id,
                status="completed",
                stats=stats,
                checklist=checklist,
                summary=f"Visited {len(visited)} page(s); {len(final_findings)} finding(s); checklist {checklist['totals']}.",
                finished=True,
            )
            report_llm = self.llm if self.config.llm.use_llm_for_report else None
            artifacts = generate_reports(
                self.store,
                run_id,
                reports_dir=self.config.storage.reports_dir,
                llm=report_llm,
            )
            return {"run_id": run_id, "status": "completed", "stats": stats, "reports": artifacts}

        except Exception as exc:
            self.store.update_run(
                run_id,
                status="failed",
                stats=stats,
                summary=str(exc)[:500],
                finished=True,
            )
            raise
        finally:
            if browser is not None:
                browser.close()
            if burp is not None:
                burp.close()
            self.store.close()
