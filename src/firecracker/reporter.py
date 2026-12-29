"""Human-style security assessment report and bug bounty report generator (grounded in SQLite)."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from firecracker.asset_graph import build_asset_graph
from firecracker.checklist import evaluate_checklist
from firecracker.llm import LlmClient, LlmError
from firecracker.skills_loader import Skill, select_relevant_skills
from firecracker.store import EvidenceStore


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", text.lower()).strip("-")
    return slug[:60] or "finding"


def _severity_badge(sev: str) -> str:
    return sev.upper()


def _truncate(text: str, limit: int = 1600) -> str:
    if not text or len(text) <= limit:
        return text or ""
    return text[:limit] + "\n... [truncated]"


def _build_grounded_executive_summary(
    run: dict[str, Any],
    pages: list[dict[str, Any]],
    txs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    llm: Optional[LlmClient],
) -> str:
    counts = Counter(f["severity"].lower() for f in findings)
    target = run["target_url"]
    mode = run["mode"]
    burp_label = (
        f"Burp Suite ({run.get('burp_edition') or 'enabled'})"
        if run.get("burp_enabled")
        else "browser-only observation (Burp disabled)"
    )

    deterministic = (
        f"An authorized {mode} web security assessment was conducted against `{target}` "
        f"under authorization reference `{run['authorization_ref']}`. "
        f"The automated session visited **{len(pages)}** page view(s), recorded **{len(txs)}** "
        f"HTTP transaction(s) via {burp_label}, and documented **{len(findings)}** finding(s): "
        f"{counts.get('critical', 0)} Critical, {counts.get('high', 0)} High, "
        f"{counts.get('medium', 0)} Medium, {counts.get('low', 0)} Low, and "
        f"{counts.get('info', 0)} Informational."
    )
    if not findings:
        deterministic += (
            " No notable passive issues were surfaced during this run; this does not rule out "
            "logic, authorization, or input-handling issues that require deeper manual review in Burp Suite."
        )
    else:
        top = ", ".join(f["title"] for f in findings[:3])
        deterministic += f" Highest-priority items to review first include: {top}."

    if llm is None:
        return deterministic

    facts = {
        "target_url": target,
        "authorization_ref": run["authorization_ref"],
        "mode": mode,
        "pages_visited": len(pages),
        "http_transactions": len(txs),
        "severity_counts": dict(counts),
        "findings": [
            {
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "confidence": f["confidence"],
                "endpoint": f["endpoint"],
            }
            for f in findings[:12]
        ],
    }
    sys_prompt = (
        "Write a concise executive summary (2 short paragraphs, neutral first-person plural "
        "or objective tone, like a real web security tester summarizing their findings to a team). "
        "Never refer to yourself in the third person or mention this prompt. "
        "Do NOT invent any findings, URLs, CVEs, or numbers outside the provided JSON facts. "
        "Do NOT include exploit payloads."
    )
    try:
        draft = llm.draft_prose(sys_prompt, f"Grounded run facts:\n{json.dumps(facts, indent=2)}")
        if draft and len(draft) >= 80:
            return draft
    except LlmError:
        pass
    return deterministic


def _format_tx_evidence(tx_map: dict[int, dict[str, Any]], tx_ids: list[int]) -> str:
    blocks: list[str] = []
    for tx_id in tx_ids[:3]:
        tx = tx_map.get(tx_id)
        if not tx:
            continue
        req = _truncate(tx.get("request_redacted") or "", 1000)
        resp = _truncate(tx.get("response_redacted") or "", 1200)
        blocks.append(
            f"**Transaction #{tx_id}** (`{tx['method']} {tx['url']}` -> HTTP {tx.get('status_code')})\n\n"
            f"```http\n{req}\n```\n\n"
            f"```http\n{resp}\n```"
        )
    return "\n\n".join(blocks)


def _render_bug_bounty_report(
    run: dict[str, Any],
    finding: dict[str, Any],
    tx_map: dict[int, dict[str, Any]],
) -> str:
    steps_md = "\n".join(
        f"{idx}. {step}" for idx, step in enumerate(finding.get("reproduction_steps") or [], start=1)
    )
    if not steps_md:
        steps_md = "1. Review the affected endpoint and captured response listed below."

    evidence_section = _format_tx_evidence(tx_map, finding.get("evidence_tx_ids") or [])
    if not evidence_section and finding.get("evidence_excerpt"):
        evidence_section = f"```text\n{finding['evidence_excerpt']}\n```"
    if not evidence_section:
        evidence_section = "_No raw HTTP transcript attached; review the screenshot/page record in SQLite._"

    screenshots = finding.get("evidence_screenshots") or []
    shots_md = (
        "\n".join(f"- `{s}`" for s in screenshots)
        if screenshots
        else "_No screenshot captured for this finding._"
    )

    cwe = finding.get("cwe") or "Not assigned"
    cvss = finding.get("cvss_estimate") or "Pending manual triage"
    method = finding.get("method") or "GET"

    return f"""# {finding['title']}

**Report ID:** {finding['id']}
**Severity:** {_severity_badge(finding['severity'])}
**Confidence:** {finding['confidence'].title()}
**CVSS Estimate:** {cvss}
**Weakness / CWE:** {cwe}
**Category:** {finding['category']}
**Affected Asset:** `{method} {finding['endpoint']}`
**Authorization Reference:** {run['authorization_ref']}
**Detection Source:** {finding['source']}

---

## Summary

{finding['description']}

## Vulnerability Details

During an authorized {run['mode']} assessment of `{run['target_url']}`, this condition was observed at `{finding['endpoint']}`. The finding is based on recorded HTTP/page evidence captured during the session and should be manually verified in context before external submission.

## Steps to Reproduce

{steps_md}

## Supporting Evidence

{evidence_section}

### Screenshots

{shots_md}

## Impact

{finding['impact']}

## Remediation

{finding['remediation']}

## Notes for Triage

- Source run ID: `{run['id']}`
- Evidence values for cookies, credentials, and authorization tokens are automatically redacted.
- Confidence level `{finding['confidence']}` reflects passive observation; verify business context and compensating controls before finalizing severity.
"""


def _render_tls_section(tls_info: Optional[dict[str, Any]]) -> str:
    if not tls_info:
        return "_Direct TLS inspection was not recorded for this run._"
    outdated = tls_info.get("outdated_protocols_accepted") or []
    return "\n".join(
        [
            f"- **HTTPS Enabled:** `{tls_info.get('is_https')}`",
            f"- **Certificate Valid:** `{tls_info.get('cert_valid')}`"
            + (f" (`{tls_info.get('cert_error')}`)" if tls_info.get("cert_error") else ""),
            f"- **Issuer / Subject:** `{tls_info.get('cert_issuer') or 'N/A'}` / `{tls_info.get('cert_subject') or 'N/A'}`",
            f"- **Expiry:** `{tls_info.get('cert_not_after') or 'N/A'}` ({tls_info.get('days_until_expiry')} days remaining)"
            if tls_info.get("days_until_expiry") is not None
            else f"- **Expiry:** `{tls_info.get('cert_not_after') or 'N/A'}`",
            f"- **Negotiated Protocol / Cipher:** `{tls_info.get('negotiated_protocol') or 'N/A'}` / `{tls_info.get('negotiated_cipher') or 'N/A'}`",
            f"- **Deprecated TLS 1.0/1.1 Accepted:** `{outdated}`",
            f"- **HTTP → HTTPS Redirect:** `{tls_info.get('http_redirects_to_https')}`"
            + (f" (`{tls_info.get('http_redirect_location')}`)" if tls_info.get("http_redirect_location") else ""),
        ]
    )


def _render_checklist_markdown(run: dict[str, Any], checklist: dict[str, Any]) -> str:
    totals = checklist.get("totals") or {}
    lines = [
        f"# VAPT 23-Category Checklist Matrix (A–W) — {run['target_url']}",
        "",
        f"**Run ID:** `{run['id']}`  ",
        f"**Categories:** {checklist.get('total_categories', 23)} | **Total Checks:** {checklist.get('total_items', 0)}  ",
        f"**Pass:** {totals.get('Pass', 0)} | **Fail:** {totals.get('Fail', 0)} | "
        f"**Not tested:** {totals.get('Not tested', 0)} | **N/A:** {totals.get('N/A', 0)}",
        "",
        "> Passive, non-destructive checks are evaluated automatically from captured HTTP, DOM, and TLS evidence. "
        "Active testing (e.g., SQL injection, XSS payload testing, command injection, SSTI, SSRF, BOLA/RBAC, "
        "rate limiting, race conditions) and white-box checks are tracked as `Not tested` and listed in the "
        "manual handoff inventory below for authorized human testing in Burp Suite / OWASP ZAP / testssl.sh / Semgrep / Trivy.",
        "",
    ]
    for cat in checklist.get("categories") or []:
        cc = cat.get("counts") or {}
        lines.append(
            f"## {cat['code']}. {cat['name']} "
            f"(Pass: {cc.get('Pass', 0)}, Fail: {cc.get('Fail', 0)}, "
            f"Not tested: {cc.get('Not tested', 0)}, N/A: {cc.get('N/A', 0)})"
        )
        lines.append("")
        lines.append("| ID | Test Item | Coverage | Status | Findings | Notes |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for item in cat.get("items") or []:
            fids = ", ".join(item.get("finding_ids") or []) or "—"
            note = str(item.get("note") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {item['id']} | {item['label']} | {item['mode']} | **{item['status']}** | {fids} | {note} |"
            )
        lines.append("")

    inv = checklist.get("manual_handoff_inventory") or {}
    lines.extend(
        [
            "## Manual Verification Handoff Inventory (For Burp Suite / Authorized Human Testing)",
            "",
            f"- **API-like endpoints ({len(inv.get('api_endpoints') or [])}):**",
        ]
    )
    for ep in (inv.get("api_endpoints") or [])[:25]:
        lines.append(f"  - `{ep}`")
    if not inv.get("api_endpoints"):
        lines.append("  - None observed passively.")

    qparams = inv.get("query_parameters") or {}
    lines.append(f"- **URLs with query parameters ({len(qparams)}):**")
    for url, params in list(qparams.items())[:25]:
        lines.append(f"  - `{url}` → params: `{', '.join(params)}`")
    if not qparams:
        lines.append("  - None observed passively.")

    forms = inv.get("forms") or []
    lines.append(f"- **HTML forms ({len(forms)}):**")
    for fm in forms[:20]:
        lines.append(f"  - `{fm['method']} {fm['action']}` (on `{fm['page_url']}`) fields=`{fm['fields']}`")
    if not forms:
        lines.append("  - None observed passively.")

    uploads = inv.get("file_uploads") or []
    lines.append(f"- **File upload forms ({len(uploads)}):** " + (str(len(uploads)) if uploads else "None observed"))
    lines.append(f"- **Auth-related paths ({len(inv.get('auth_pages') or [])}):** " + (", ".join(f"`{u}`" for u in (inv.get("auth_pages") or [])[:10]) or "None observed"))
    lines.append(f"- **Admin-like paths ({len(inv.get('admin_paths') or [])}):** " + (", ".join(f"`{u}`" for u in (inv.get("admin_paths") or [])[:10]) or "None observed"))
    lines.append(f"- **Payment/checkout paths ({len(inv.get('payment_paths') or [])}):** " + (", ".join(f"`{u}`" for u in (inv.get("payment_paths") or [])[:10]) or "None observed"))
    lines.append(f"- **WebSocket URLs ({len(inv.get('websockets') or [])}):** " + (", ".join(f"`{u}`" for u in (inv.get("websockets") or [])[:10]) or "None observed"))
    lines.append("")
    return "\n".join(lines)


def _render_skills_section(active_skills: list[Skill]) -> str:
    if not active_skills:
        return "_No contextual skill playbooks matched this run._"
    blocks: list[str] = []
    for s in active_skills:
        cids = ", ".join(s.checklist_ids) if s.checklist_ids else "—"
        blocks.append(
            f"### {s.name} (`{s.id}`)\n\n"
            f"- **Category:** `{s.category}` | **Checklist refs:** `{cids}`\n"
            f"- **Summary:** {s.description}\n\n"
            f"{s.body}"
        )
    return "\n\n".join(blocks)


def _render_assessment_report(
    run: dict[str, Any],
    pages: list[dict[str, Any]],
    txs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    notes: list[dict[str, Any]],
    exec_summary: str,
    tx_map: dict[int, dict[str, Any]],
    checklist: dict[str, Any],
    tls_info: Optional[dict[str, Any]],
    active_skills: list[Skill],
) -> str:
    counts = Counter(f["severity"].lower() for f in findings)
    scope = run.get("scope") or {}
    window = scope.get("window") or {}

    summary_rows = "\n".join(
        f"| {f['id']} | {_severity_badge(f['severity'])} | {f['confidence'].title()} | "
        f"{f['title']} | `{f['endpoint']}` |"
        for f in findings
    ) or "| — | — | — | No findings recorded | — |"

    detailed_blocks: list[str] = []
    for f in findings:
        steps_md = "\n".join(
            f"{idx}. {s}" for idx, s in enumerate(f.get("reproduction_steps") or [], start=1)
        )
        ev_md = _format_tx_evidence(tx_map, f.get("evidence_tx_ids") or [])
        if not ev_md and f.get("evidence_excerpt"):
            ev_md = f"```text\n{f['evidence_excerpt']}\n```"
        shots = f.get("evidence_screenshots") or []
        shots_md = "\n".join(f"- Screenshot: `{s}`" for s in shots)
        detailed_blocks.append(
            f"""### {f['id']}: {f['title']}

- **Severity:** {_severity_badge(f['severity'])} | **Confidence:** {f['confidence'].title()} | **CWE:** {f.get('cwe') or 'N/A'} | **CVSS Est.:** {f.get('cvss_estimate') or 'Pending'}
- **Endpoint:** `{f.get('method') or 'GET'} {f['endpoint']}`
- **Source:** `{f['source']}`

**Observation**

{f['description']}

**Impact**

{f['impact']}

**Verification Steps**

{steps_md or '1. Inspect the recorded endpoint and HTTP response headers/body.'}

**Evidence**

{ev_md or '_No raw HTTP excerpt recorded._'}
{shots_md}

**Recommended Fix**

{f['remediation']}
"""
        )

    findings_section = "\n---\n\n".join(detailed_blocks) if detailed_blocks else (
        "_No passive issues were identified during this automated pass._"
    )

    pages_md = "\n".join(
        f"- `{p['url']}`" + (f" — {p['title']}" if p.get("title") else "")
        for p in pages[:50]
    ) or "- None recorded"

    notes_md = "\n".join(
        f"- [{n.get('note_type', 'note')}] step {n.get('step')}: {n['content']}"
        for n in notes[-25:]
    ) or "- None recorded"

    stats = run.get("stats") or {}
    totals = checklist.get("totals") or {}
    tls_md = _render_tls_section(tls_info)
    skills_md = _render_skills_section(active_skills)
    cat_summary_rows = "\n".join(
        f"| {c['code']} | {c['name']} | {c['counts'].get('Pass', 0)} | "
        f"{c['counts'].get('Fail', 0)} | {c['counts'].get('Not tested', 0)} | "
        f"{c['counts'].get('N/A', 0)} |"
        for c in checklist.get("categories") or []
    )

    return f"""# Web Security Assessment Report — {run['target_url']}

**Run ID:** `{run['id']}`
**Status:** {run['status']}
**Assessment Mode:** `{run['mode']}` (non-destructive, passive)
**Authorization Reference:** {run['authorization_ref']}
**Authorized Hosts:** {', '.join(f'`{h}`' for h in run.get('authorized_hosts') or [])}
**Authorization Window:** {window.get('start', 'N/A')} to {window.get('end', 'N/A')}
**Started (UTC):** {run['started_at']}
**Finished (UTC):** {run.get('finished_at') or 'In progress'}
**Browser Backend:** `{run['browser_backend']}`
**Burp Suite:** {'Enabled (' + (run.get('burp_edition') or 'connected') + ')' if run.get('burp_enabled') else 'Disabled'}
**LLM Model:** `{run['llm_provider']} / {run.get('llm_model') or 'N/A'}`

---

## 1. Executive Summary

{exec_summary}

| Severity | Count |
| --- | ---: |
| Critical | {counts.get('critical', 0)} |
| High | {counts.get('high', 0)} |
| Medium | {counts.get('medium', 0)} |
| Low | {counts.get('low', 0)} |
| Info | {counts.get('info', 0)} |

---

## 2. Scope & Methodology

This review followed a controlled, read-only workflow:

1. **Scope Verification:** Every URL and host was validated against `scope.yaml` (orchestrator hard gate, browser `allowedOrigins`, and Burp scope filtering).
2. **Traffic Capture & Recon:** In-scope pages were visited using `{run['browser_backend']}` with traffic routed through Burp Suite Proxy when enabled.
3. **Passive Analysis:** Captured HTTP transactions and page forms were checked deterministically for security header gaps, cookie attributes, CORS configuration, verbose error messages, sensitive query parameters, missing CSRF token fields, and information disclosure. Existing Burp Pro scanner issues are ingested automatically when available.
4. **Evidence & Triage:** Findings and HTTP evidence (with sensitive secrets redacted) were stored in SQLite for offline reproduction and review. Active verification, business-logic checks, and authentication/authorization matrix testing remain human-reviewed inside Burp Suite.

**Coverage Metrics**

- Pages visited: **{len(pages)}**
- HTTP transactions recorded: **{len(txs)}**
- Steps executed: **{stats.get('steps', 'N/A')}**
- Out-of-scope requests blocked: **{stats.get('blocked_out_of_scope', 0)}**
- Errors encountered: **{stats.get('errors', 0)}**

---

## 3. Findings Summary

| ID | Severity | Confidence | Title | Endpoint |
| --- | --- | --- | --- | --- |
{summary_rows}

---

## 4. Detailed Findings

{findings_section}

---

## 5. TLS / Transport Hygiene Summary (Category H)

{tls_md}

---

## 6. 23-Category VAPT Checklist Summary (A–W)

**Totals ({checklist.get('total_items', 0)} checks):** Pass: **{totals.get('Pass', 0)}** | Fail: **{totals.get('Fail', 0)}** | Not tested: **{totals.get('Not tested', 0)}** | N/A: **{totals.get('N/A', 0)}**

Full item-by-item matrix and manual Burp Suite handoff inventory: `checklist_matrix.md`.

| Cat | Category Name | Pass | Fail | Not tested | N/A |
| --- | --- | ---: | ---: | ---: | ---: |
{cat_summary_rows}

---

## 7. Visited Pages

{pages_md}

---

## 8. Reviewer Notes & Log Highlights

{notes_md}

---

## 9. Contextual Defensive Skill Playbooks (Up to 5 Selected)

{skills_md}

---

## 10. Limitations & Recommended Next Steps

- This automated pass is **non-destructive and passive by default**; it does **not** run automated SQL injection, XSS payload injection, command injection, SSTI, SSRF, XXE, brute-force, or race-condition attacks.
- Use `checklist_matrix.md` to track manual verification in Burp Suite / OWASP ZAP / testssl.sh / Semgrep / Trivy for all `Not tested` items (especially BOLA/IDOR, RBAC, authentication flows, input validation, business logic, and payment security).
- Verify any `Tentative` findings manually in Burp Suite before filing externally.
"""


def generate_reports(
    store: EvidenceStore,
    run_id: str,
    *,
    reports_dir: str | Path,
    llm: Optional[LlmClient] = None,
) -> dict[str, Any]:
    """Generates assessment_report.md, checklist_matrix.md, bug_bounty_reports/*.md, and summary.json."""
    run = store.get_run(run_id)
    if not run:
        raise ValueError(f"Run ID not found: {run_id}")

    pages = store.get_pages(run_id)
    txs = store.get_http_transactions(run_id)
    findings = store.get_findings(run_id)
    notes = store.get_notes(run_id)
    tx_map = {int(t["id"]): t for t in txs}
    tls_info = run.get("tls_info")
    overrides = store.get_checklist_overrides(run_id)
    checklist = evaluate_checklist(
        pages=pages,
        txs=txs,
        findings=findings,
        tls_info=tls_info,
        recon_info=(run.get("stats") or {}).get("recon"),
        whitebox_result=run.get("whitebox"),
        overrides=overrides,
    )
    store.update_run(run_id, checklist=checklist)

    out_dir = Path(reports_dir) / run_id
    bb_dir = out_dir / "bug_bounty_reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    bb_dir.mkdir(parents=True, exist_ok=True)

    checklist_path = out_dir / "checklist_matrix.md"
    checklist_path.write_text(_render_checklist_markdown(run, checklist), encoding="utf-8")

    active_skills = select_relevant_skills(
        target_url=run["target_url"],
        pages=pages,
        txs=txs,
        findings=findings,
        whitebox_enabled=bool(run.get("whitebox")),
        requested_ids=(run.get("scope") or {}).get("skills") or [],
        max_skills=5,
    )

    exec_summary = _build_grounded_executive_summary(run, pages, txs, findings, llm)
    assessment_md = _render_assessment_report(
        run, pages, txs, findings, notes, exec_summary, tx_map, checklist, tls_info, active_skills
    )
    assessment_path = out_dir / "assessment_report.md"
    assessment_path.write_text(assessment_md, encoding="utf-8")

    bb_paths: list[str] = []
    for f in findings:
        if f["severity"].lower() in {"info"} and f["confidence"].lower() == "tentative":
            continue
        slug = _slugify(f["title"])
        bb_path = bb_dir / f"{f['id']}-{slug}.md"
        bb_path.write_text(_render_bug_bounty_report(run, f, tx_map), encoding="utf-8")
        bb_paths.append(str(bb_path))

    asset_graph = build_asset_graph(run=run, pages=pages, txs=txs, findings=findings)
    graph_path = out_dir / "asset_graph.json"
    graph_path.write_text(json.dumps(asset_graph, indent=2), encoding="utf-8")

    counts = Counter(f["severity"].lower() for f in findings)
    summary_payload = {
        "run_id": run_id,
        "target_url": run["target_url"],
        "authorization_ref": run["authorization_ref"],
        "status": run["status"],
        "mode": run["mode"],
        "pages_visited": len(pages),
        "http_transactions": len(txs),
        "finding_counts": dict(counts),
        "total_findings": len(findings),
        "checklist_totals": checklist.get("totals") or {},
        "checklist_items": checklist.get("total_items", 0),
        "active_skills": [s.to_summary() for s in active_skills],
        "asset_graph_stats": asset_graph["stats"],
        "tls_info": tls_info,
        "findings": [
            {
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "confidence": f["confidence"],
                "category": f["category"],
                "cwe": f["cwe"],
                "endpoint": f["endpoint"],
                "method": f["method"],
                "source": f["source"],
            }
            for f in findings
        ],
        "artifacts": {
            "assessment_report": str(assessment_path),
            "checklist_matrix": str(checklist_path),
            "asset_graph": str(graph_path),
            "bug_bounty_reports": bb_paths,
        },
    }
    summary_path = out_dir / "summary.json"
    summary_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")
    return {
        "output_dir": str(out_dir),
        "assessment_report": str(assessment_path),
        "checklist_matrix": str(checklist_path),
        "asset_graph": str(graph_path),
        "bug_bounty_reports": bb_paths,
        "summary_json": str(summary_path),
        "total_findings": len(findings),
        "finding_counts": dict(counts),
        "checklist_totals": checklist.get("totals") or {},
        "asset_graph_stats": asset_graph["stats"],
    }
