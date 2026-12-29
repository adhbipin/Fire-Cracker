# Fire Cracker — Development Log & Continuation Guide

This file records the architecture, local environment facts, build progress, issues/gotchas encountered, and exact steps to continue or troubleshoot development.

## 1. Local Environment Discovered (2026-12-28)

- **OS**: macOS (Darwin 27.3.0 arm64)
- **Python**: `3.14.2` (`/Library/Frameworks/Python.framework/Versions/3.14/bin/python3`)
  - Pre-installed packages: `httpx`, `yaml`, `pydantic`, `pytest`, `rich`, `click`, `fastapi`, `uvicorn`.
  - `mcp` Python SDK is **not** installed → implemented a clean, zero-dependency JSON-RPC 2.0 stdio MCP client (`src/firecracker/mcp_client.py`).
- **Node**: `v26.11.0` (`/usr/local/bin/node`, `/opt/homebrew/bin/node`), `npm`, `npx`, `uv` available.
- **Docker**: not installed (no local Juice Shop container; verification uses a temporary loopback test server that is deleted after testing).
- **Burp Suite**: `/Applications/Burp Suite.app` (Community Edition).
  - Extension installed: `/Users/bipin/mcp-server/build/libs/burp-mcp-all.jar` (PortSwigger `mcp-server`).
  - Stdio-to-SSE bridge: `/Users/bipin/mcp-server/libs/mcp-proxy-all.jar --sse-url http://127.0.0.1:9876`.
  - Ports `127.0.0.1:8080` (proxy) and `127.0.0.1:9876` (MCP SSE) are **currently closed** (Burp is not open during build).
  - Burp Community does **not** register `get_scanner_issues`, `generate_collaborator_payload`, or `get_collaborator_interactions` (Pro-only per `Tools.kt`).
- **Playwright MCP**: `0.0.87` at `/opt/homebrew/bin/playwright-mcp` with cached Firefox (`~/Library/Caches/ms-playwright/firefox-1586/`).
- **OpenCode `browse` MCP**: `0.5.2` at `/Users/bipin/.local/bin/browse`.
  - Relay running on `http://127.0.0.1:19988`, currently `pairingState: "paired-offline"` (paired browser extension is not currently open).
  - Exposes 3 tools: `status()`, `tabs(...)`, `execute(code, timeoutMs, tab)`.
- **Ollama**: running at `http://127.0.0.1:11434`.
  - Installed model: `mannix/dolphin-2.9-llama3-8b:latest` (8K context, `capabilities: ["completion"]`, **no native `tools` capability**).

## 2. Key Technical Gotchas Caught Early

1. **Playwright MCP 0.0.87 flag mismatch vs requirements doc**:
   - `--allowed-hosts` restricts the MCP HTTP server itself, **not** browser navigation targets.
   - `--allowed-origins` restricts browser request origins (though Playwright warns it is not a hard security boundary and does not affect redirects).
   - Therefore, enforcement is implemented in 3 places: Orchestrator `ScopeGate` (hard block), browser `--allowed-origins` / `browse.tabs(allowedOrigins=...)`, and Burp scope verification.
2. **Playwright MCP 0.0.87 parameter names**:
   - Uses `target` (not `ref`) for `browser_click`, `browser_type`, `browser_fill_form`, `browser_take_screenshot`, `browser_select_option`.
3. **Firefox loopback proxying**:
   - To route `http://127.0.0.1` / `localhost` through Burp (`127.0.0.1:8080`), Playwright needs a temporary `--config` JSON with:
     `{"browser": {"launchOptions": {"firefoxUserPrefs": {"network.proxy.allow_hijacking_localhost": true}}}}`.
   - Learned from `/Users/bipin/.local/bin/check-burp-firefox`.
4. **Ollama model lacks native tool-calling**:
   - `mannix/dolphin-2.9-llama3-8b:latest` has `context_length: 8192` and only `completion` capability.
   - `llm.py` detects capabilities via `/api/tags` (`tool_mode: "auto"`), using strict structured JSON action prompts + resilient JSON extraction/repair for completion-only models, and OpenAI-compatible tool calls when supported.
5. **Burp MCP history reads may prompt for approval**:
   - PortSwigger's extension may block `get_proxy_http_history` until approved in Burp's MCP tab, and requests hang if Proxy Intercept is ON.
   - `burp.py` uses bounded timeouts, logs clear hints, and degrades cleanly without crashing the whole run.
6. **Secret redaction**:
   - Passwords, Bearer tokens, cookies, API keys, and sensitive form inputs are redacted before entering SQLite, audit logs, LLM prompts, and reports.

## 3. Architecture & Module Map

- `src/firecracker/config.py`: Pydantic config models for `scope.yaml` + YAML loader/writer.
- `src/firecracker/scope.py`: Hard `ScopeGate` (host/wildcard/port/window/authorization ref), `RateLimiter`, `SecretRedactor`, destructive/state-changing action classifier.
- `src/firecracker/store.py`: SQLite evidence store (`runs`, `pages`, `http_transactions`, `findings`, `audit_log`, `notes`).
- `src/firecracker/mcp_client.py`: Stdio JSON-RPC 2.0 MCP client (supports server `ping`, stderr tailing, clean shutdown, timeouts).
- `src/firecracker/browser.py`: Unified `BrowserBackend` interface with `PlaywrightMcpBrowser` and `OpencodeBrowseBrowser`.
- `src/firecracker/burp.py`: `BurpMcpClient` wrapping PortSwigger MCP tools (`get_proxy_http_history`, `get_proxy_http_history_regex`, `get_proxy_websocket_history`, `create_repeater_tab`, `create_repeater_tab_http2`, `send_http1_request`, `send_http2_request`, `get_scanner_issues` on Pro). Also provides direct loopback proxy reachability checks.
- `src/firecracker/llm.py`: `LlmClient` supporting Ollama (`/api/chat` + `/api/tags`) and OpenRouter (`/chat/completions`). Strict JSON action parser + repair + grounded narrative helper.
- `src/firecracker/passive.py`: Deterministic passive security analyzer run over Burp HTTP history (or browser network observations if Burp is disabled) — headers, cookies, CORS, verbose errors, sensitive URL params, CSRF forms, HTTP methods, mixed content, info disclosure, reflection markers.
- `src/firecracker/orchestrator.py`: Full loop (preflight → scope gate → proxy capture check → optional login → recon/browse → passive triage → LLM reasoning loop → guarded Burp testing → evidence capture → stop condition).
- `src/firecracker/reporter.py`: Human-style pentester assessment report + individual Bug Bounty reports (HackerOne/Bugcrowd format) + `summary.json`, grounded strictly in SQLite evidence.
- `src/firecracker/scorecard.py`: Compares run findings against an optional expected-findings JSON baseline (TP/FP/FN precision/recall).
- `src/firecracker/cli.py`: Click + Rich CLI (`doctor`, `init`, `scan`, `runs`, `report`, `scorecard`).

## 4. Build Status

- [x] Environment inspection & architecture analysis
- [x] Core modules implemented (strictly passive/read-only automated loop; no autonomous raw HTTP sending or payload generation)
- [x] Unit & integration tests passing (`11 passed`)
- [x] End-to-end verification (Playwright MCP headless Firefox + Ollama `mannix/dolphin-2.9-llama3-8b:latest` + SQLite + passive form check + report & bug bounty report generation against ephemeral loopback server; temp server deleted)
- [ ] Live Burp MCP capture verification (pending user starting Burp Suite on `127.0.0.1:8080` & `127.0.0.1:9876`)
- [ ] OpenCode `browse` live verification (pending user opening paired browser extension)

## 5. Known Open Items / Resume Instructions

- **Scope boundary**: `orchestrator.py` and `burp.py` are intentionally limited to authorized **passive/read-only** assessment (site mapping, Burp Proxy history capture, Burp Pro existing scanner issue ingestion, Repeater tab queueing for manual review, deterministic passive checks, SQLite evidence, and report generation). No autonomous active probing/exploitation (`send_http1_request`) or payload generation is executed.
- **If Burp Suite isn't running**:
  1. Launch `/Applications/Burp Suite.app`.
  2. Confirm Proxy listener is on `127.0.0.1:8080` (Intercept OFF for autonomous crawling).
  3. Confirm MCP tab is enabled on `127.0.0.1:9876` (and approve HTTP history reads when prompted).
  4. Run `./firecracker doctor` to verify all green.
- **To run tests**:
  ```bash
  PYTHONPATH=src pytest -v
  ```
- **To continue debugging a failed scan**:
  - Check `audit_log` inside `evidence/firecracker.db` for the latest `run_id`.
  - Regenerate reports offline with `./firecracker report <run_id>`.
- **If a session stops mid-build**:
  - Check Section 4 above and re-run `PYTHONPATH=src pytest -v` to see current state.

## 6. Issues Encountered During Build

1. **`PassiveFinding` missing `evidence_screenshots` field** (caught by `tests/test_passive.py`):
   - Added `evidence_screenshots: list[str] = field(default_factory=list)` to `PassiveFinding` in `src/firecracker/passive.py`.
2. **Stale `action.target` attribute in `orchestrator.py`** (caught by ephemeral E2E test with Ollama):
   - After narrowing `AgentAction` to passive actions (`navigate`, `screenshot`, `record_finding`, `finish`), updated `orchestrator.py` audit logging from `action.target` to `action.title`.
3. **LLM executive summary wording**:
   - `mannix/dolphin-2.9-llama3-8b:latest` echoed the system-prompt persona phrase ("an experienced web application security engineer..."); tightened the `reporter.py` prompt to write directly in neutral first-person/objective tone without third-person persona framing.
4. **Removed autonomous raw HTTP sender**:
   - Removed unused `send_http1_request` from `burp.py` and active action variants from `AgentAction` so the automated system stays strictly passive, non-destructive, and human-reviewed for any active Burp verification.
5. **Burp Suite & OpenCode `browse` offline during build**:
   - Live Burp MCP capture (`127.0.0.1:8080` / `9876`) and OpenCode `browse` (`paired-offline`) could not be exercised live without the desktop apps/extension open. Run `./firecracker doctor` once open, then run a scoped passive scan.
6. **`SEC_ERROR_UNKNOWN_ISSUER` on HTTPS targets through Burp**:
   - Playwright MCP runs `--isolated`, so its temporary Firefox profile does not trust Burp's CA certificate (even if the user's manual Firefox profile does).
   - Fixed by defaulting `browser.ignore_https_errors: true` in `write_default_scope` when `burp_enabled=True` (and in `scope.example.yaml` / `scope.yaml`), adding `--ignore-https-errors` to `firecracker scan`, and adding an actionable hint in `PlaywrightMcpBrowser.navigate()`.
7. **23-Category VAPT Checklist integration (`Website_Security_Testing_Checklist.pdf`)**:
   - Added `src/firecracker/tls_check.py` (direct read-only TLS certificate, expiry, hostname, TLS 1.0/1.1 acceptance, and non-following HTTP→HTTPS redirect check).
   - Added `src/firecracker/checklist.py` modeling all 23 categories (`A`–`W`), evaluating passive checks from SQLite/TLS evidence (`Pass` / `Fail` / `Not tested` / `N/A`), and generating a manual verification handoff inventory for Burp Suite / ZAP / `testssl.sh` / Semgrep / Trivy.
   - Expanded `browser.py` (`storage_keys` key names only — values never read, `external_scripts` for SRI, `js_libraries`, `ws_references`) and fixed the JS regex literal with a raw string `r"""() => {` to eliminate Python 3.14 `SyntaxWarning`.
   - Expanded `passive.py` (Permissions-Policy, COOP, Cache-Control on sensitive/JSON endpoints, directory listing, source maps, passive JWT header/claim checks, passive OAuth `state`/`redirect_uri` checks, Web Storage key names, missing SRI, outdated jQuery hint, `ws://`, TLS finding conversion).
   - Added safe SQLite `ALTER TABLE` column migrations in `store.py` (`runs.tls_info_json`, `runs.checklist_json`, `pages.extra_meta_json`) so existing databases upgrade seamlessly.
   - Updated `orchestrator.py`, `reporter.py`, and `cli.py` to persist TLS + checklist data and emit `reports/<run-id>/checklist_matrix.md`.
   - Intentionally **excluded** automated active exploitation (SQLi, XSS/CMDi/SSTI/SSRF/XXE payload injection, brute-force/lockout fuzzing, and automated request tampering); those categories are explicitly tracked as `Not tested` with handoff inventory entries.
8. **Local Web UI (`./firecracker ui`)**:
   - Added `src/firecracker/web.py` (FastAPI bound to `127.0.0.1:8765`, live `/api/status`, `/api/models`, `/api/scans`, `/api/jobs`, `/api/runs`, report/bug-bounty readers with strict path-traversal guards, and single-scan concurrency cap).
   - Added self-contained `src/firecracker/static/index.html` (zero external CDN/build deps, warm monochrome editorial styling, safe HTML-escaped Markdown viewer, live Ollama model selector + OpenRouter toggle, live activity log, and inline report/checklist/bug-bounty viewer).
   - Added `./firecracker ui` command in `cli.py`, `fastapi`/`uvicorn` deps and `package-data` in `pyproject.toml`, and `tests/test_web_ui.py`.
9. **Multi-run `UNIQUE constraint failed: findings.id` + macOS TLS CA + Burp history pagination (`20261228-144511-05700d`)**:
   - `findings.id` was `TEXT PRIMARY KEY` instead of composite `PRIMARY KEY (run_id, id)`, so the second run trying to insert `FC-001` crashed. Updated schema and added automatic `_migrate_findings_pk()` preserving existing rows.
   - Python 3.14 on macOS lacked root CA certs in default OpenSSL path, causing `tls_check.py` to report false `cert_valid=False`. Switched to `certifi.where()` when installed.
   - `_sync_burp_history()` previously read `offset=0` across all hosts (risking missing current-target traffic behind >200 older Burp items). Switched to `get_proxy_http_history_regex` filtered by escaped target host name, plus a 1.5s hydration wait/re-observe for JS-rendered SPAs returning 0 links/forms on initial load.
   - UI Findings tab now displays a red error banner with `run.summary` whenever `run.status === "failed"`.
10. **Burp MCP missing scheme + TLS timeout + safe metadata recon (`20261228-144914-347790`)**:
    - PortSwigger's `ProxyHttpRequestResponse.toSerializableForm()` only returns `{request, response, notes}` (no scheme/port), causing `_parse_http_history_item()` to default HTTPS targets to `http://` and silently skip HSTS/Mixed Content/Secure-cookie checks. Fixed by passing `default_scheme`/`default_port` from `scope_gate.config.target_url`.
    - Fixed `H.06` in `checklist.py` so it reports `Not tested` (instead of `Pass`) when TLS handshake times out, and bumped `tls_check.py` timeout from 5s to 10s with 1 retry.
    - Added `src/firecracker/recon.py` for low-impact read-only public checks: DNS IP resolution (`Q.02`), `robots.txt`, `sitemap.xml` URL discovery, `/.well-known/security.txt`, benign non-existent path custom-404 check (`M.04`), HTTP `OPTIONS` method check (`E.11`), and passive JS-bundle API/tech extraction (`Q.03`/`Q.04`).
    - Added `not_tested_breakdown` (`manual`, `whitebox`, `partial`) in `checklist.py`, `web.py`, and `index.html`.
11. **Local White-Box Static Audit & Interactive Checklist Tracker (`A`–`W`)**:
    - Added `src/firecracker/whitebox.py` (defensive, offline static checks over a user-supplied local repo directory: redacted secret patterns, code hygiene sinks, weak crypto/RNG, strong password hashing & RLS presence, lockfile/Dependabot checks, optional `npm audit --omit=dev`, Dockerfile/Compose, GitHub Actions, Terraform, card-data identifiers, and installed CLI audit tool detection).
    - Added `source_dir` to `ScopeConfig`, `--source-dir` on `firecracker scan`, and standalone `firecracker whitebox <dir>` CLI command.
    - Added `runs.whitebox_json` column and `checklist_overrides` SQLite table in `store.py` so manual tester results (`Pass` / `Fail` / `Not tested` / `N/A` + note) persist per run and regenerate `checklist_matrix.md` / `assessment_report.md` / `summary.json`.
    - Added `POST /api/runs/{run_id}/whitebox` and `POST /api/runs/{run_id}/checklist/{item_id}` in `web.py`, plus the interactive filterable checklist tracker UI and local source audit panel inside the `Checklist Matrix (A–W)` tab in `index.html`.
    - Scope boundary retained: automated active exploitation/injection attacks (SQLi, XSS/CMDi/SSTI/SSRF/XXE payloads, brute-force, race conditions) remain manual in Burp Suite and are recorded via the interactive tracker.
12. **Playwright `domcontentloaded` 60s timeout after Burp probe (`20261228-155759-cf6e8a`)**:
    - On `https://bedpdadhikari.vercel.app/`, TLS, DNS/recon, and `_verify_burp_capture()` all passed, then the redundant second `browser.navigate(initial_url)` stalled on `domcontentloaded` for 60s while SPA modulepreload scripts were in flight through Burp.
    - Fixed by reusing the observation returned by `_verify_burp_capture()` (normalizing `obs.url` back to `initial_url` so `_fc_probe=` stays out of reports), adding `--timeout-navigation=30000`, retrying once on timeout with an `observe()` fallback in `PlaywrightMcpBrowser.navigate()`, ignoring hash-only LLM URLs (`#services`), and stopping cleanly instead of spamming duplicate LLM screenshots when the frontier is empty.
13. **Strix-Inspired Modular Defensive Skills Architecture (`usestrix/strix`)**:
    - Implemented Strix's on-demand skill-loading pattern (up to 5 context-matched plain-Markdown playbooks injected per run) strictly for **defensive passive review, white-box triage, framework hardening, and remediation** — intentionally excluding Strix's offensive exploit payloads, WAF bypasses, and Docker attack sandbox (Docker is also not installed locally).
    - Added 11 modular skill files under `src/firecracker/skills/` (`application_security_testing`, `web_app_review`, `api_security_review`, `owasp_top_10_triage`, `code_security_review`, `framework_react_nextjs_vercel`, `framework_supabase`, `framework_fastapi_python`, `auth_jwt_oauth_review`, `ci_and_container_hygiene`, `fix_and_retest`).
    - Added `src/firecracker/skills_loader.py` (YAML frontmatter parser, context corpus scoring, `max_skills=5` selector, compact prompt formatter for local 8K Ollama models).
    - Wired into `config.py` (`skills`), `orchestrator.py` (planner prompt injection), `reporter.py` (Section 9 playbooks + `summary.json`), `web.py` (`/api/skills`, `/api/skills/{id}`, `active_skills` in `/api/runs/{id}`), `cli.py` (`./firecracker skills` and `--skill`), `index.html` (`Skills (Auto)` tab), `pyproject.toml`, and `tests/test_skills.py`.
14. **Auto-Launcher for Burp Suite, Paired Browser & Ollama**:
    - Added `src/firecracker/launcher.py` (detects macOS paired browser from `browse pair --list` — e.g. `/Applications/Microsoft Edge.app` — opens `/Applications/Burp Suite.app` if ports `8080`/`9876` are closed, opens `/Applications/Ollama.app` or `ollama serve` if `11434` is closed, and polls with bounded timeouts).
    - Added standalone script `scripts/ensure-services.sh` and `./firecracker ensure-services` CLI command.
    - Wired `auto_launch: bool = True` into `ScopeConfig`, `Orchestrator.run()` (opt out via `--no-auto-launch`), `POST /api/services/launch` in `web.py`, and `Auto-open Burp & browser` checkbox + `Open Services` button in `index.html`.
15. **ARTEX-Inspired Defensive Hardening & Asset Graph (`BaaRai/ARTEX`)**:
    - Did **not** clone or vendor `BaaRai/ARTEX` (autonomous offensive exploitation/PTY/pivoting Go+Postgres+Docker framework with reported supply-chain risks in unofficial forks).
    - Adopted its clean defensive patterns natively in Python:
      - Egress never-list (`is_never_listed_host` blocking cloud metadata IPs `169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `fd00:ec2::254`, link-local, multicast, unspecified) plus explicit `denied_hosts` deny rules in `ScopeConfig` / `ScopeGate`.
      - Evidence-backed Asset Graph (`src/firecracker/asset_graph.py`) linking `host -> dns_ip`, `page`, `form`, `external_script`, `websocket`, `api`, `finding`, and `http_tx` (`evidenced_by`), written to `reports/<run-id>/asset_graph.json`, served at `GET /api/runs/{run_id}/asset-graph`, and displayed in the **Asset Graph** tab in `index.html`.
16. **Safe Browser UI Exploration (`click`, `hover`, `go_back`), Single Authorized Login & External Defensive Tools**:
    - Extended `BrowserBackend` (`PlaywrightMcpBrowser`, `OpencodeBrowseBrowser`) with `hover()`, expanded `AgentAction` (`click`, `hover`, `go_back`), and added `is_blocked_auto_click()` in `scope.py` to block autonomous account creation (`signup`, `register`, `create account`), form submissions, deletions, logouts, and purchases.
    - Wired `_maybe_perform_login()` in `orchestrator.py` — performs a **single** authorized login only when `auth.enabled: true` and `FIRECRACKER_USER`/`FIRECRACKER_PASS` env vars are set (passwords registered with `SecretRedactor`). Never creates accounts automatically and never accepts passwords in the Web UI.
    - Integrated optional external defensive CLIs automatically when installed: `testssl` / `testssl.sh` (`tls_check.py`, `H.07`), `gitleaks --redact` (`W.01`, `W.02`), `semgrep` (`W.12`), `trivy` (`O.03`), and `pip-audit` (`O.02`), plus passive `S.11` (CDN headers) and `L.06` (server config) checks in `checklist.py`.
    - Updated `./firecracker doctor` to show status and exact install commands for optional defensive tools (fixed an accidental multi-match replacement on `console.print(table)` in `cli.py`).
17. **Fixed truncated `inspect_tls_and_redirect()` returning `None` (`'NoneType' object has no attribute 'to_dict'`)**:
    - A previous multi-match `edit_file` targeting `return result` inserted `_run_optional_testssl` inside `inspect_tls_and_redirect()` in `src/firecracker/tls_check.py`, creating two early nested function definitions and causing `inspect_tls_and_redirect()` to fall off the end and return `None`.
    - Removed both duplicated nested blocks in `tls_check.py`, verified zero duplicate/nested defs across all modules via AST check, and added `test_inspect_tls_and_redirect_returns_assessment_object` in `tests/test_checklist_and_tls.py`.
