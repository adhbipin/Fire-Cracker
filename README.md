# Fire Cracker

Authorized passive web security assessment orchestrator built on **Burp Suite** (MCP), **Playwright MCP** / **OpenCode `browse`**, and **Ollama** (with optional OpenRouter config), backed by **SQLite** evidence storage and Markdown + bug bounty report generation.

> **Authorization & Scope Boundary:** Use Fire Cracker strictly on systems you own or have written authorization to test. By design, the automated loop is **non-destructive and passive/read-only**: it performs scoped site mapping, captures traffic through Burp Suite Proxy, runs deterministic passive security checks, ingests existing Burp Pro scanner issues if available, stores redacted evidence in SQLite, and writes human-readable assessment and bug bounty reports. It does **not** perform automated exploitation, payload generation, or autonomous HTTP request tampering — deeper active verification stays manual inside Burp Suite.

## Quick Start (Web UI — Recommended)

Launch the local web interface (bound to `127.0.0.1:8765`) to enter a target URL, pick your installed Ollama model (or OpenRouter), watch live scan progress, and browse findings, the 23-category checklist matrix, and bug bounty reports:

```bash
./firecracker ui
```

## Quick Start (CLI)

1. Make sure **Burp Suite** is open with:
   - Proxy listener on `127.0.0.1:8080` (Intercept **OFF**)
   - PortSwigger MCP extension enabled on `127.0.0.1:9876`
2. Check your local setup:
   ```bash
   ./firecracker doctor
   ```
3. Generate a scope/authorization file:
   ```bash
   ./firecracker init \
     --target "https://your-authorized-app.example" \
     --auth-ref "Own app / Written auth ref" \
     --out scope.yaml
   ```
4. Run an automated passive assessment:
   ```bash
   ./firecracker scan scope.yaml
   ```
   Optional flags:
   - `--browser opencode_browse` to drive your real browser via OpenCode `browse` (when connected)
   - `--browser playwright` (default) for isolated Firefox routed directly through Burp proxy
   - `--no-burp` for browser-only passive observation when Burp is closed
   - `--no-llm` for deterministic crawling without Ollama
   - `--headed` to watch Playwright browse live
   - `--model <name>` to override the Ollama model
   - `--source-dir /path/to/repo` to run offline defensive white-box checks (Categories `F`, `O`, `S`, `T`, `U`, `W`) alongside the passive scan
   - `--skill <id>` (repeatable, max 5) to pin specific defensive skill playbooks instead of auto-selection
5. Auto-open Burp Suite, Ollama, and your browser if not already running (also runs automatically when an assessment starts unless `--no-auto-launch` is passed):
   ```bash
   ./scripts/ensure-services.sh
   # or: ./firecracker ensure-services --browser opencode_browse
   ```
6. List available Strix-inspired defensive skill playbooks:
   ```bash
   ./firecracker skills
   ```
6. Run a standalone offline white-box audit on a local repository:
   ```bash
   ./firecracker whitebox /path/to/your-project
   ```
6. Inspect saved runs or regenerate reports offline:
   ```bash
   ./firecracker runs
   ./firecracker report <run-id>
   ./firecracker scorecard <run-id> --baseline expected.json
   ```

## Generated Reports

Each run writes to `reports/<run-id>/`:
- `assessment_report.md` — pentester-style report (executive summary, scope, methodology, coverage metrics, findings, TLS hygiene summary, 23-category checklist summary, evidence, remediation, limitations)
- `checklist_matrix.md` — full item-by-item **23-category VAPT checklist (A–W)** (`Pass` / `Fail` / `Not tested` / `N/A`) plus a **manual verification handoff inventory** (API endpoints, query parameters, forms, file uploads, auth/admin/payment paths, WebSockets) for authorized testing in Burp Suite / OWASP ZAP / `testssl.sh` / Semgrep / Trivy
- `asset_graph.json` — evidence-backed attack-surface graph linking hosts, DNS IPs, pages, APIs, forms, third-party script origins, WebSockets, findings, and captured HTTP transactions (viewable in the UI **Asset Graph** tab)
- `bug_bounty_reports/FC-XXX-<slug>.md` — standalone submission-ready bug bounty write-up per finding (severity, CWE, CVSS estimate, reproduction steps, redacted evidence, impact, remediation)
- `summary.json` — machine-readable summary including checklist totals and TLS summary

### Optional Defensive Audit Tools
Run `./firecracker doctor` to check which external defensive CLIs are installed. When present, Fire Cracker runs them automatically (no extra config):
- **TLS cipher suite audit (`H.07`):** `testssl` (`brew install testssl`)
- **SAST, secrets, container & dependency audits (`W.01`, `W.02`, `W.12`, `O.02`, `O.03`):** `brew install semgrep trivy gitleaks` and `python3 -m pip install pip-audit`

### Optional Single Authorized Login (No Auto Account Creation)
Fire Cracker **does not** automatically register accounts or submit arbitrary forms. To explore authenticated pages with your own existing test account, enable `auth` in `scope.yaml` and export credentials via env vars (they are never written to SQLite or reports):
```bash
export FIRECRACKER_USER="test@example.com"
export FIRECRACKER_PASS="your-test-password"
./firecracker scan scope.yaml
```

### Passive + White-Box Automation vs. Manual Active Testing
- **Automated (passive/read-only web)**: TLS certificate & redirect hygiene, security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, `Cache-Control`), cookie flags, CORS, error/stack trace disclosure, directory listing, source maps, passive JWT/OAuth checks, Web Storage key names (values never read), SRI, outdated jQuery hints, `ws://`, CSRF token presence, DNS/`robots.txt`/`sitemap.xml`/`OPTIONS`/custom-404 checks, and passive JS-bundle API/tech extraction.
- **Automated (optional local white-box)**: pass a local project folder (`--source-dir` or inside the Web UI) to scan offline for secret patterns (redacted), unsafe code sinks, weak crypto/RNG, strong password hashing/RLS presence, lockfile/Dependabot, optional `npm audit`, Dockerfile/Compose, GitHub Actions, Terraform, and card-data identifiers.
- **Interactive manual tracker**: inside `./firecracker ui` → **Checklist Matrix (A–W)**, filter all 257 items by status/type/keyword, record `Pass` / `Fail` / `Not tested` / `N/A` with notes for any manual/active check verified in Burp Suite, and save straight into SQLite + regenerated Markdown reports.
- Fire Cracker intentionally does **not** perform automated active exploitation (SQL injection, XSS/command/SSTI/SSRF/XXE payload injection, brute-force fuzzing, or automated request tampering).

## Development

See [DEVELOP.md](DEVELOP.md) for architecture details, local environment notes, gotchas, and resume instructions.

Run tests:
```bash
PYTHONPATH=src pytest -v
```
