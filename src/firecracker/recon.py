"""Safe, read-only public metadata, DNS, OPTIONS, and custom-404 hygiene checks."""

from __future__ import annotations

import hashlib
import re
import secrets
import socket
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from firecracker.passive import PassiveFinding
from firecracker.scope import ScopeGate

RISKY_METHODS = {"PUT", "DELETE", "TRACE", "TRACK", "CONNECT"}
JS_API_RE = re.compile(r"""["'](/api/[A-Za-z0-9_\-/]{1,80}|https?://[A-Za-z0-9.\-]+\.supabase\.co(?:/[A-Za-z0-9_\-/]*)?)["']""")


def _cafile() -> str | bool:
    try:
        import certifi

        return certifi.where()
    except ImportError:
        return True


def _fp(cat: str, key: str) -> str:
    return hashlib.sha256(f"{cat}|{key}".encode("utf-8")).hexdigest()[:20]


def run_safe_recon(
    target_url: str,
    scope_gate: ScopeGate,
    *,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Performs low-impact read-only checks: DNS, robots.txt, sitemap.xml, security.txt, OPTIONS, custom 404."""
    safe_url = scope_gate.enforce_url(target_url, context="safe_recon")
    parsed = urlparse(safe_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    host = parsed.hostname or ""

    out: dict[str, Any] = {
        "dns_ips": [],
        "robots_txt_present": None,
        "robots_disallowed": [],
        "sitemap_urls": [],
        "security_txt_present": None,
        "custom_404_status": None,
        "custom_404_has_default_banner": None,
        "options_allow": [],
        "options_risky_methods": [],
    }

    # 1. DNS lookup (Category Q.02)
    try:
        infos = socket.getaddrinfo(host, None)
        out["dns_ips"] = sorted({str(i[4][0]) for i in infos if i and i[4]})[:12]
    except OSError:
        out["dns_ips"] = []

    verify = _cafile()
    with httpx.Client(follow_redirects=False, timeout=timeout, verify=verify) as client:
        # 2. robots.txt (public crawler policy)
        try:
            r = client.get(urljoin(origin + "/", "robots.txt"))
            out["robots_txt_present"] = r.status_code == 200
            if r.status_code == 200 and "text" in r.headers.get("content-type", "text").lower():
                disallowed = []
                for line in r.text.splitlines()[:200]:
                    m = re.match(r"(?i)^\s*disallow:\s*(\S+)", line)
                    if m:
                        disallowed.append(m.group(1)[:100])
                out["robots_disallowed"] = disallowed[:25]
        except httpx.HTTPError:
            pass

        # 3. sitemap.xml (public route discovery)
        try:
            r = client.get(urljoin(origin + "/", "sitemap.xml"))
            if r.status_code == 200 and "<loc>" in r.text:
                locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)[:50]
                in_scope = []
                for loc in locs:
                    if scope_gate.is_host_allowed(urlparse(loc).hostname or ""):
                        in_scope.append(loc)
                out["sitemap_urls"] = in_scope[:25]
        except httpx.HTTPError:
            pass

        # 4. /.well-known/security.txt (public disclosure policy)
        try:
            r = client.get(urljoin(origin + "/", ".well-known/security.txt"))
            out["security_txt_present"] = r.status_code == 200
        except httpx.HTTPError:
            pass

        # 5. Benign random non-existent path for custom 404 check (Category M.04)
        probe_path = f"/.fc-not-found-{secrets.token_hex(4)}"
        try:
            r = client.get(urljoin(origin + "/", probe_path.lstrip("/")))
            out["custom_404_status"] = r.status_code
            body_l = (r.text or "").lower()
            default_banner = bool(
                re.search(r"<hr><center>(?:nginx|openresty|apache)/?\d*", body_l)
                or "whitelabel error page" in body_l
                or "traceback (most recent call last)" in body_l
            )
            out["custom_404_has_default_banner"] = default_banner
        except httpx.HTTPError:
            pass

        # 6. HTTP OPTIONS check (Category E.11)
        try:
            r = client.options(safe_url)
            allow_hdr = r.headers.get("allow") or r.headers.get("access-control-allow-methods") or ""
            methods = sorted({m.strip().upper() for m in allow_hdr.split(",") if m.strip()})
            out["options_allow"] = methods
            out["options_risky_methods"] = [m for m in methods if m in RISKY_METHODS]
        except httpx.HTTPError:
            pass

    return out


def extract_passive_js_hints(txs: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Extracts passive API/service endpoint clues from already-captured JavaScript responses."""
    apis: set[str] = set()
    tech: set[str] = set()
    for tx in txs:
        ctype = str(tx.get("content_type") or "").lower()
        body = str(tx.get("response_redacted") or "")
        if "javascript" in ctype or str(tx.get("url") or "").endswith(".js"):
            if "supabase" in body.lower() or "supabase" in str(tx.get("url") or "").lower():
                tech.add("Supabase")
            if "react" in body[:4000].lower() or "__react" in body.lower():
                tech.add("React")
            for m in JS_API_RE.findall(body):
                apis.add(m[:120])
    return {"js_apis": sorted(apis)[:30], "js_tech": sorted(tech)[:15]}


def findings_from_recon(target_url: str, recon: dict[str, Any]) -> list[PassiveFinding]:
    out: list[PassiveFinding] = []
    risky = recon.get("options_risky_methods") or []
    if risky:
        out.append(
            PassiveFinding(
                fingerprint=_fp("options-methods", target_url),
                title=f"Potentially Unnecessary HTTP Methods Advertised ({', '.join(risky)})",
                severity="low",
                confidence="firm",
                category="http-methods",
                cwe="CWE-749",
                cvss_estimate="3.7 (Low)",
                endpoint=target_url,
                method="OPTIONS",
                description=f"The `OPTIONS` response advertised methods `{', '.join(recon.get('options_allow') or [])}` including `{', '.join(risky)}`.",
                impact="Unnecessary HTTP methods (especially `TRACE`, `PUT`, or `DELETE`) widen attack surface if improperly restricted server-side.",
                reproduction_steps=[
                    f"Send `OPTIONS {target_url}`.",
                    "Inspect `Allow` / `Access-Control-Allow-Methods` headers and verify each advertised method is required and authorized.",
                ],
                remediation="Restrict allowed HTTP methods to only those required by each endpoint.",
                evidence_excerpt=f"Allow: {', '.join(recon.get('options_allow') or [])}",
            )
        )
    if recon.get("custom_404_has_default_banner") is True:
        out.append(
            PassiveFinding(
                fingerprint=_fp("default-404", target_url),
                title="Default Server/Framework Error Page Exposed on 404 Responses",
                severity="info",
                confidence="firm",
                category="error-handling",
                cwe="CWE-200",
                cvss_estimate="2.0 (Info)",
                endpoint=target_url,
                method="GET",
                description="A request to a benign non-existent path returned a default web server/framework error page.",
                impact="Default error pages may reveal server software, versions, or routing internals.",
                reproduction_steps=[
                    f"Request a non-existent URL under `{target_url}`.",
                    "Confirm a custom branded error page is served without server version banners.",
                ],
                remediation="Configure custom 404/500 error pages that omit framework/server details.",
                evidence_excerpt=f"404 probe status={recon.get('custom_404_status')}; default banner detected",
            )
        )
    return out
