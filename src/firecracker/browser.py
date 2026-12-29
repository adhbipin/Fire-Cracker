"""Unified browser automation layer supporting Playwright MCP and OpenCode `browse` MCP."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from firecracker.config import BrowserConfig
from firecracker.mcp_client import McpError, StdioMcpClient
from firecracker.scope import ScopeGate, ScopeViolationError


@dataclass
class PageObservation:
    url: str
    title: str = ""
    snapshot: str = ""
    links: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    console_errors: list[str] = field(default_factory=list)
    network_requests: list[str] = field(default_factory=list)
    screenshot_path: Optional[str] = None
    storage_keys: dict[str, list[str]] = field(default_factory=dict)
    external_scripts: list[dict[str, Any]] = field(default_factory=list)
    js_libraries: list[str] = field(default_factory=list)
    ws_references: list[str] = field(default_factory=list)


def check_opencode_browse_status(browse_bin: str) -> dict[str, Any]:
    """Queries `browse status --json` without mutating state."""
    p = Path(browse_bin)
    if not p.exists():
        return {"installed": False, "connected": False, "nextStep": f"{browse_bin} not found"}
    try:
        proc = subprocess.run(
            [str(p), "status", "--json"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        data = json.loads(proc.stdout)
        return data if isinstance(data, dict) else {"connected": False, "raw": proc.stdout[:300]}
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"installed": True, "connected": False, "error": str(exc)}


def _extract_url_from_playwright_text(text: str, fallback: str) -> str:
    m = re.search(r"Page URL:\s*(\S+)", text)
    if m:
        return m.group(1).strip()
    m = re.search(r"- URL:\s*(\S+)", text)
    if m:
        return m.group(1).strip()
    return fallback


def _extract_title_from_playwright_text(text: str) -> str:
    m = re.search(r"Page Title:\s*(.+)", text)
    return m.group(1).strip() if m else ""


def _extract_snapshot_yaml(text: str) -> str:
    if "### Snapshot" in text:
        part = text.split("### Snapshot", 1)[1].strip()
        return part
    return text.strip()


def _parse_links_from_text(base_url: str, raw_links: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for href in raw_links:
        if not href:
            continue
        href = href.strip()
        if href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            continue
        absolute = urljoin(base_url, href)
        parsed = urlparse(absolute)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            continue
        normalized = parsed._replace(fragment="").geturl()
        if normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


class BrowserBackend(ABC):
    name: str = "base"

    @abstractmethod
    def start(self) -> None: ...

    @abstractmethod
    def close(self) -> None: ...

    @abstractmethod
    def navigate(self, url: str) -> PageObservation: ...

    @abstractmethod
    def observe(self, current_url: str = "") -> PageObservation: ...

    @abstractmethod
    def click(self, target: str, *, description: str = "") -> PageObservation: ...

    @abstractmethod
    def hover(self, target: str, *, description: str = "") -> PageObservation: ...

    @abstractmethod
    def type_text(
        self, target: str, text: str, *, submit: bool = False, description: str = ""
    ) -> PageObservation: ...

    @abstractmethod
    def select_option(self, target: str, values: list[str], *, description: str = "") -> PageObservation: ...

    @abstractmethod
    def go_back(self) -> PageObservation: ...

    @abstractmethod
    def screenshot(self, save_path: Path) -> Optional[str]: ...

    @abstractmethod
    def network_requests(self) -> list[str]: ...

    def __enter__(self) -> "BrowserBackend":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class PlaywrightMcpBrowser(BrowserBackend):
    """Drives Playwright MCP (0.0.87+) with traffic routed through Burp proxy."""

    name = "playwright"

    def __init__(
        self,
        config: BrowserConfig,
        scope_gate: ScopeGate,
        *,
        proxy_url: Optional[str],
        output_dir: Path,
    ) -> None:
        self.config = config
        self.scope_gate = scope_gate
        self.proxy_url = proxy_url
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._client: Optional[StdioMcpClient] = None
        self._last_url: str = scope_gate.config.target_url

    def _build_command(self, tmpdir: Path) -> list[str]:
        cmd = [
            self.config.playwright_node,
            self.config.playwright_bin,
            f"--browser={self.config.browser_type}",
            "--isolated",
            f"--output-dir={self.output_dir}",
            f"--allowed-origins={';'.join(self.scope_gate.allowed_origins())}",
            "--timeout-navigation=30000",
        ]
        if self.config.headless:
            cmd.append("--headless")
        if self.config.ignore_https_errors:
            cmd.append("--ignore-https-errors")
        if self.proxy_url:
            cmd.append(f"--proxy-server={self.proxy_url}")
        if (
            self.config.browser_type == "firefox"
            and self.proxy_url
            and self.config.allow_localhost_proxy
            and self.scope_gate.target_uses_loopback()
        ):
            prefs_file = tmpdir / "playwright-firefox-prefs.json"
            prefs_file.write_text(
                json.dumps(
                    {
                        "browser": {
                            "launchOptions": {
                                "firefoxUserPrefs": {
                                    "network.proxy.allow_hijacking_localhost": True
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            cmd.extend(["--config", str(prefs_file)])
        return cmd

    def start(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="fc-pw-")
        cmd = self._build_command(Path(self._tmpdir.name))
        self._client = StdioMcpClient(
            cmd,
            name="playwright",
            cwd=self._tmpdir.name,
            default_timeout=float(self.config.action_timeout_seconds),
        )
        self._client.start()

    def close(self) -> None:
        if self._client is not None:
            try:
                if "browser_close" in self._client.tools:
                    self._client.call_tool("browser_close", {}, timeout=10)
            except McpError:
                pass
            self._client.close()
            self._client = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

    def _require_client(self) -> StdioMcpClient:
        if self._client is None:
            raise RuntimeError("PlaywrightMcpBrowser not started")
        return self._client

    def _enforce_post_nav_scope(self, obs_url: str) -> None:
        if obs_url and obs_url.startswith(("http://", "https://")):
            try:
                self.scope_gate.enforce_url(obs_url, context="post-navigation redirect")
            except ScopeViolationError:
                # Immediately retreat to about:blank / previous page
                try:
                    self._require_client().call_tool("browser_navigate_back", {}, timeout=15)
                except McpError:
                    pass
                raise

    def _enrich_dom_metadata(self, obs: PageObservation) -> PageObservation:
        client = self._require_client()
        if "browser_evaluate" not in client.tools:
            return obs
        js = r"""() => {
            const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 120).map(a => a.href);
            const forms = Array.from(document.querySelectorAll('form')).slice(0, 30).map(f => ({
                action: f.getAttribute('action') || location.href,
                method: (f.getAttribute('method') || 'GET').toUpperCase(),
                inputs: Array.from(f.querySelectorAll('input, textarea, select')).slice(0, 25).map(el => ({
                    tag: el.tagName.toLowerCase(),
                    type: (el.getAttribute('type') || 'text').toLowerCase(),
                    name: el.getAttribute('name') || '',
                    id: el.getAttribute('id') || '',
                    placeholder: el.getAttribute('placeholder') || ''
                }))
            }));
            const comments = [];
            const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
            let n;
            while ((n = walker.nextNode()) && comments.length < 15) {
                const t = (n.nodeValue || '').trim();
                if (t.length >= 4) comments.push(t.slice(0, 200));
            }
            const lsKeys = [];
            const ssKeys = [];
            try { for (let i = 0; i < Math.min(localStorage.length, 40); i++) lsKeys.push(String(localStorage.key(i))); } catch (e) {}
            try { for (let i = 0; i < Math.min(sessionStorage.length, 40); i++) ssKeys.push(String(sessionStorage.key(i))); } catch (e) {}
            const externalScripts = Array.from(document.querySelectorAll('script[src]'))
                .map(s => ({
                    src: s.src || s.getAttribute('src') || '',
                    integrity: s.getAttribute('integrity') || '',
                    crossorigin: s.getAttribute('crossorigin') || ''
                }))
                .filter(s => /^https?:\/\//i.test(s.src) && !s.src.startsWith(location.origin))
                .slice(0, 40);
            const jsLibraries = [];
            try { if (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) jsLibraries.push('jquery/' + window.jQuery.fn.jquery); } catch (e) {}
            try { if (window.angular && window.angular.version && window.angular.version.full) jsLibraries.push('angular/' + window.angular.version.full); } catch (e) {}
            try { if (window.React && window.React.version) jsLibraries.push('react/' + window.React.version); } catch (e) {}
            try { if (window.Vue && window.Vue.version) jsLibraries.push('vue/' + window.Vue.version); } catch (e) {}
            const htmlSample = (document.documentElement ? document.documentElement.outerHTML : '').slice(0, 25000);
            const wsRefs = Array.from(new Set((htmlSample.match(/wss?:\/\/[A-Za-z0-9._:\-\/]+/g) || []).slice(0, 15)));
            return {
                url: location.href,
                title: document.title,
                links,
                forms,
                comments,
                storageKeys: { localStorage: lsKeys, sessionStorage: ssKeys },
                externalScripts,
                jsLibraries,
                wsRefs
            };
        }"""
        try:
            res = client.call_tool("browser_evaluate", {"function": js}, timeout=15)
            if not res.is_error and res.text:
                data = _extract_json_from_eval(res.text)
                if isinstance(data, dict):
                    obs.url = str(data.get("url") or obs.url)
                    obs.title = str(data.get("title") or obs.title)
                    obs.links = _parse_links_from_text(obs.url, data.get("links") or [])
                    obs.forms = list(data.get("forms") or [])
                    if isinstance(data.get("storageKeys"), dict):
                        obs.storage_keys = {
                            k: [str(x) for x in (v or [])]
                            for k, v in data["storageKeys"].items()
                        }
                    obs.external_scripts = list(data.get("externalScripts") or [])
                    obs.js_libraries = [str(x) for x in (data.get("jsLibraries") or [])]
                    obs.ws_references = [str(x) for x in (data.get("wsRefs") or [])]
        except McpError:
            pass
        return obs

    def _console_errors(self) -> list[str]:
        client = self._require_client()
        if "browser_console_messages" not in client.tools:
            return []
        try:
            res = client.call_tool("browser_console_messages", {"level": "error"}, timeout=10)
            if not res.is_error and res.text.strip():
                return [ln.strip() for ln in res.text.splitlines() if ln.strip()][:20]
        except McpError:
            pass
        return []

    def network_requests(self) -> list[str]:
        client = self._require_client()
        if "browser_network_requests" not in client.tools:
            return []
        try:
            res = client.call_tool("browser_network_requests", {"static": False}, timeout=10)
            if not res.is_error and res.text.strip():
                return [ln.strip() for ln in res.text.splitlines() if ln.strip()][:100]
        except McpError:
            pass
        return []

    def _build_observation(self, raw_text: str, fallback_url: str) -> PageObservation:
        url = _extract_url_from_playwright_text(raw_text, fallback_url)
        title = _extract_title_from_playwright_text(raw_text)
        snapshot = _extract_snapshot_yaml(raw_text)
        obs = PageObservation(url=url, title=title, snapshot=snapshot)
        obs = self._enrich_dom_metadata(obs)
        self._enforce_post_nav_scope(obs.url)
        obs.console_errors = self._console_errors()
        obs.network_requests = self.network_requests()
        self._last_url = obs.url
        return obs

    def navigate(self, url: str) -> PageObservation:
        import time

        safe_url = self.scope_gate.enforce_url(url, context="browser.navigate")
        last_exc: Optional[McpError] = None
        for attempt in range(2):
            try:
                res = self._require_client().call_tool(
                    "browser_navigate", {"url": safe_url}, raise_on_error=True
                )
                return self._build_observation(res.text, safe_url)
            except McpError as exc:
                msg = str(exc)
                if (
                    self.proxy_url
                    and not self.config.ignore_https_errors
                    and any(tok in msg for tok in ("SEC_ERROR_UNKNOWN_ISSUER", "ERR_CERT_", "SSL_ERROR_"))
                ):
                    raise McpError(
                        f"{msg}\nHint: Playwright uses an isolated Firefox profile without Burp's CA "
                        "certificate. Set `browser.ignore_https_errors: true` in scope.yaml or pass "
                        "`--ignore-https-errors`."
                    ) from exc
                if "Timeout" in msg or "timed out" in msg.lower():
                    last_exc = exc
                    if attempt == 0:
                        time.sleep(1.0)
                        continue
                    # Fallback: page may have rendered HTML while a subresource stalled domcontentloaded
                    try:
                        obs = self.observe(safe_url)
                        if obs.snapshot.strip() or obs.title.strip():
                            return obs
                    except McpError:
                        pass
                raise
        raise last_exc or McpError(f"Navigation timed out for {safe_url}")

    def observe(self, current_url: str = "") -> PageObservation:
        res = self._require_client().call_tool("browser_snapshot", {}, raise_on_error=True)
        return self._build_observation(res.text, current_url or self._last_url)

    def click(self, target: str, *, description: str = "") -> PageObservation:
        res = self._require_client().call_tool(
            "browser_click",
            {"target": target, "element": description or target},
            raise_on_error=True,
        )
        return self._build_observation(res.text, self._last_url)

    def hover(self, target: str, *, description: str = "") -> PageObservation:
        res = self._require_client().call_tool(
            "browser_hover",
            {"target": target, "element": description or target},
            raise_on_error=True,
        )
        return self._build_observation(res.text, self._last_url)

    def type_text(
        self, target: str, text: str, *, submit: bool = False, description: str = ""
    ) -> PageObservation:
        res = self._require_client().call_tool(
            "browser_type",
            {
                "target": target,
                "text": text,
                "submit": submit,
                "element": description or target,
            },
            raise_on_error=True,
        )
        return self._build_observation(res.text, self._last_url)

    def select_option(
        self, target: str, values: list[str], *, description: str = ""
    ) -> PageObservation:
        res = self._require_client().call_tool(
            "browser_select_option",
            {"target": target, "values": values, "element": description or target},
            raise_on_error=True,
        )
        return self._build_observation(res.text, self._last_url)

    def go_back(self) -> PageObservation:
        res = self._require_client().call_tool("browser_navigate_back", {}, raise_on_error=True)
        return self._build_observation(res.text, self._last_url)

    def screenshot(self, save_path: Path) -> Optional[str]:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        # Playwright MCP resolves explicit filenames against cwd (tmpdir) unless absolute;
        # use the output-dir filename or absolute path safely.
        target_name = save_path.name
        try:
            res = self._require_client().call_tool(
                "browser_take_screenshot",
                {"filename": target_name, "type": "png", "fullPage": False},
                timeout=30,
            )
            if res.is_error:
                return None
            # Check both tmpdir and output_dir for saved screenshot
            candidates = [self.output_dir / target_name]
            if self._tmpdir is not None:
                candidates.append(Path(self._tmpdir.name) / target_name)
            for cand in candidates:
                if cand.exists():
                    if cand.resolve() != save_path.resolve():
                        save_path.write_bytes(cand.read_bytes())
                        cand.unlink(missing_ok=True)
                    return str(save_path)
            return None
        except McpError:
            return None


class OpencodeBrowseBrowser(BrowserBackend):
    """Drives the user's real browser through OpenCode's `browse` MCP."""

    name = "opencode_browse"

    def __init__(
        self,
        config: BrowserConfig,
        scope_gate: ScopeGate,
        *,
        read_only: bool = False,
        output_dir: Path,
    ) -> None:
        self.config = config
        self.scope_gate = scope_gate
        self.read_only = read_only
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self._client: Optional[StdioMcpClient] = None
        self._tab_id: Optional[str] = None
        self._last_url: str = scope_gate.config.target_url

    def start(self) -> None:
        status = check_opencode_browse_status(self.config.browse_bin)
        if not status.get("connected"):
            hint = status.get("nextStep") or "Open the browser profile with the browse extension enabled."
            raise RuntimeError(f"OpenCode `browse` browser is not connected: {hint}")

        self._client = StdioMcpClient(
            [self.config.browse_bin, "mcp"],
            name="browse",
            default_timeout=float(self.config.action_timeout_seconds),
        )
        self._client.start()

        safe_start = self.scope_gate.enforce_url(
            self.scope_gate.config.target_url, context="browse.tabs.new"
        )
        res = self._client.call_tool(
            "tabs",
            {
                "action": "new",
                "url": safe_start,
                "group": self.config.browse_group,
                "allowedOrigins": self.scope_gate.allowed_origins(),
                "readOnly": self.read_only,
            },
            raise_on_error=True,
        )
        self._tab_id = _extract_tab_id(res.text)
        if not self._tab_id:
            # Fallback: list our group's tabs
            listed = self._client.call_tool(
                "tabs", {"action": "list", "group": self.config.browse_group}
            )
            self._tab_id = _extract_tab_id(listed.text)
        if not self._tab_id:
            raise RuntimeError(f"Could not determine tab ID from browse MCP output: {res.text[:300]}")
        self._last_url = safe_start

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.call_tool(
                    "tabs", {"action": "close", "group": self.config.browse_group}, timeout=10
                )
            except McpError:
                pass
            self._client.close()
            self._client = None

    def _exec(self, code: str) -> str:
        if self._client is None or not self._tab_id:
            raise RuntimeError("OpencodeBrowseBrowser not started")
        res = self._client.call_tool(
            "execute",
            {"tab": self._tab_id, "code": code, "timeoutMs": self.config.action_timeout_seconds * 1000},
            raise_on_error=True,
        )
        return res.text

    def _collect_state(self) -> PageObservation:
        js = r"""
        const data = await page.evaluate(() => {
            const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 120).map(a => a.href);
            const forms = Array.from(document.querySelectorAll('form')).slice(0, 30).map(f => ({
                action: f.getAttribute('action') || location.href,
                method: (f.getAttribute('method') || 'GET').toUpperCase(),
                inputs: Array.from(f.querySelectorAll('input, textarea, select')).slice(0, 25).map(el => ({
                    tag: el.tagName.toLowerCase(),
                    type: (el.getAttribute('type') || 'text').toLowerCase(),
                    name: el.getAttribute('name') || '',
                    id: el.getAttribute('id') || '',
                    placeholder: el.getAttribute('placeholder') || ''
                }))
            }));
            const interactive = Array.from(document.querySelectorAll('a, button, input, select, textarea, [role="button"], [role="link"]'))
                .slice(0, 80)
                .map((el, i) => {
                    const label = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('name') || el.getAttribute('id') || '').trim().replace(/\s+/g, ' ').slice(0, 80);
                    const id = el.id ? '#' + el.id : '';
                    const name = el.getAttribute('name') ? `[name="${el.getAttribute('name')}"]` : '';
                    const selector = id || (el.tagName.toLowerCase() + name);
                    return `[${i}] <${el.tagName.toLowerCase()}> selector=${selector} text="${label}" href="${el.getAttribute('href') || ''}"`;
                });
            const lsKeys = [];
            const ssKeys = [];
            try { for (let i = 0; i < Math.min(localStorage.length, 40); i++) lsKeys.push(String(localStorage.key(i))); } catch (e) {}
            try { for (let i = 0; i < Math.min(sessionStorage.length, 40); i++) ssKeys.push(String(sessionStorage.key(i))); } catch (e) {}
            const externalScripts = Array.from(document.querySelectorAll('script[src]'))
                .map(s => ({
                    src: s.src || s.getAttribute('src') || '',
                    integrity: s.getAttribute('integrity') || '',
                    crossorigin: s.getAttribute('crossorigin') || ''
                }))
                .filter(s => /^https?:\/\//i.test(s.src) && !s.src.startsWith(location.origin))
                .slice(0, 40);
            const jsLibraries = [];
            try { if (window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery) jsLibraries.push('jquery/' + window.jQuery.fn.jquery); } catch (e) {}
            try { if (window.angular && window.angular.version && window.angular.version.full) jsLibraries.push('angular/' + window.angular.version.full); } catch (e) {}
            try { if (window.React && window.React.version) jsLibraries.push('react/' + window.React.version); } catch (e) {}
            try { if (window.Vue && window.Vue.version) jsLibraries.push('vue/' + window.Vue.version); } catch (e) {}
            const htmlSample = (document.documentElement ? document.documentElement.outerHTML : '').slice(0, 25000);
            const wsRefs = Array.from(new Set((htmlSample.match(/wss?:\/\/[A-Za-z0-9._:\-\/]+/g) || []).slice(0, 15)));
            return {
                url: location.href,
                title: document.title,
                bodyText: (document.body ? document.body.innerText : '').slice(0, 3500),
                links,
                forms,
                interactive,
                storageKeys: { localStorage: lsKeys, sessionStorage: ssKeys },
                externalScripts,
                jsLibraries,
                wsRefs
            };
        });
        return JSON.stringify(data);
        """
        raw = self._exec(js)
        parsed = _extract_json_from_eval(raw)
        if not isinstance(parsed, dict):
            return PageObservation(url=self._last_url, snapshot=raw[:3000])
        url = str(parsed.get("url") or self._last_url)
        if url.startswith(("http://", "https://")):
            self.scope_gate.enforce_url(url, context="browse.observe")
        self._last_url = url
        snapshot = "Interactive elements:\n" + "\n".join(parsed.get("interactive") or [])
        if parsed.get("bodyText"):
            snapshot += "\n\nVisible text:\n" + str(parsed["bodyText"])[:2500]
        return PageObservation(
            url=url,
            title=str(parsed.get("title") or ""),
            snapshot=snapshot,
            links=_parse_links_from_text(url, parsed.get("links") or []),
            forms=list(parsed.get("forms") or []),
            storage_keys=(
                {k: [str(x) for x in (v or [])] for k, v in parsed["storageKeys"].items()}
                if isinstance(parsed.get("storageKeys"), dict)
                else {}
            ),
            external_scripts=list(parsed.get("externalScripts") or []),
            js_libraries=[str(x) for x in (parsed.get("jsLibraries") or [])],
            ws_references=[str(x) for x in (parsed.get("wsRefs") or [])],
        )

    def navigate(self, url: str) -> PageObservation:
        safe = self.scope_gate.enforce_url(url, context="browse.navigate")
        self._exec(f"await page.goto({json.dumps(safe)}, {{ waitUntil: 'domcontentloaded' }});")
        return self._collect_state()

    def observe(self, current_url: str = "") -> PageObservation:
        return self._collect_state()

    def click(self, target: str, *, description: str = "") -> PageObservation:
        self._exec(f"await page.locator({json.dumps(target)}).first().click();")
        return self._collect_state()

    def hover(self, target: str, *, description: str = "") -> PageObservation:
        self._exec(f"await page.locator({json.dumps(target)}).first().hover();")
        return self._collect_state()

    def type_text(
        self, target: str, text: str, *, submit: bool = False, description: str = ""
    ) -> PageObservation:
        submit_js = "await page.keyboard.press('Enter');" if submit else ""
        self._exec(
            f"await page.locator({json.dumps(target)}).first().fill({json.dumps(text)}); {submit_js}"
        )
        return self._collect_state()

    def select_option(
        self, target: str, values: list[str], *, description: str = ""
    ) -> PageObservation:
        self._exec(f"await page.locator({json.dumps(target)}).first().selectOption({json.dumps(values)});")
        return self._collect_state()

    def go_back(self) -> PageObservation:
        self._exec("await page.goBack();")
        return self._collect_state()

    def screenshot(self, save_path: Path) -> Optional[str]:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._exec(f"await page.screenshot({{ path: {json.dumps(str(save_path))}, fullPage: false }});")
            return str(save_path) if save_path.exists() else None
        except McpError:
            return None

    def network_requests(self) -> list[str]:
        return []


def _extract_json_from_eval(text: str) -> Any:
    s = text.strip()
    if s.startswith("### Result"):
        s = s.split("### Result", 1)[1].strip()
        if "\n### " in s:
            s = s.split("\n### ", 1)[0].strip()
    # Try direct JSON
    for candidate in (s, _unwrap_code_fence(s)):
        try:
            val = json.loads(candidate)
            if isinstance(val, str) and (val.startswith("{") or val.startswith("[")):
                try:
                    return json.loads(val)
                except json.JSONDecodeError:
                    return val
            return val
        except json.JSONDecodeError:
            continue
    # Fallback: find outermost JSON object
    start = s.find("{")
    end = s.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(s[start : end + 1])
        except json.JSONDecodeError:
            pass
    return None


def _unwrap_code_fence(text: str) -> str:
    m = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    return m.group(1).strip() if m else text


def _extract_tab_id(text: str) -> Optional[str]:
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            if data.get("tab"):
                return str(data["tab"])
            if data.get("id"):
                return str(data["id"])
            tabs = data.get("tabs")
            if isinstance(tabs, list) and tabs and isinstance(tabs[0], dict):
                return str(tabs[0].get("tab") or tabs[0].get("id") or "") or None
    except json.JSONDecodeError:
        pass
    m = re.search(r'"tab"\s*:\s*"([^"]+)"', text)
    if m:
        return m.group(1)
    m = re.search(r"\btab\s*[:=]\s*([A-Za-z0-9_\-:]+)", text)
    return m.group(1) if m else None


def create_browser_backend(
    config: BrowserConfig,
    scope_gate: ScopeGate,
    *,
    burp_enabled: bool,
    proxy_url: Optional[str],
    output_dir: Path,
    read_only: bool = False,
) -> BrowserBackend:
    choice = config.backend
    if choice == "auto":
        if burp_enabled and proxy_url:
            choice = "playwright"
        else:
            status = check_opencode_browse_status(config.browse_bin)
            choice = "opencode_browse" if status.get("connected") else "playwright"
    if choice == "opencode_browse":
        return OpencodeBrowseBrowser(
            config, scope_gate, read_only=read_only, output_dir=output_dir
        )
    return PlaywrightMcpBrowser(
        config,
        scope_gate,
        proxy_url=proxy_url if burp_enabled else None,
        output_dir=output_dir,
    )
