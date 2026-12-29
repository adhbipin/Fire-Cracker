"""Burp Suite MCP adapter wrapping PortSwigger's mcp-server extension."""

from __future__ import annotations

import hashlib
import json
import socket
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from firecracker.config import BurpConfig
from firecracker.mcp_client import McpError, StdioMcpClient
from firecracker.scope import ScopeGate, ensure_non_destructive


def check_tcp_port(url: str, timeout: float = 1.5) -> bool:
    parsed = urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclass
class BurpHistoryEntry:
    method: str
    url: str
    host: str
    port: int
    status_code: Optional[int]
    request_raw: str
    response_raw: str
    content_type: str
    dedup_key: str


def _parse_http_history_item(
    raw_item: Any,
    *,
    default_scheme: str = "http",
    default_port: Optional[int] = None,
) -> Optional[BurpHistoryEntry]:
    if isinstance(raw_item, str):
        raw_item = raw_item.strip()
        if not raw_item:
            return None
        try:
            obj = json.loads(raw_item)
        except json.JSONDecodeError:
            return None
    elif isinstance(raw_item, dict):
        obj = raw_item
    else:
        return None

    req_raw = str(obj.get("request") or obj.get("httpRequest") or "")
    resp_raw = str(obj.get("response") or obj.get("httpResponse") or "")
    if not req_raw:
        return None

    first_line = req_raw.splitlines()[0] if req_raw.splitlines() else ""
    parts = first_line.split()
    method = parts[0].upper() if len(parts) >= 1 else "GET"
    target_path = parts[1] if len(parts) >= 2 else "/"

    headers_lower = _parse_headers(req_raw)
    host_header = headers_lower.get("host", "")
    url = str(obj.get("url") or "")
    host = str(obj.get("host") or "")
    port = int(obj.get("port") or 0)

    if not url:
        if target_path.startswith(("http://", "https://")):
            url = target_path
        elif host_header:
            explicit_https = bool(obj.get("https") or obj.get("usesHttps"))
            if port == 443 or explicit_https or (not port and default_scheme == "https"):
                scheme = "https"
            else:
                scheme = "http"
            url = f"{scheme}://{host_header}{target_path}"
    parsed = urlparse(url)
    if not host:
        host = parsed.hostname or host_header.split(":")[0]
    if not port:
        port = parsed.port or default_port or (443 if parsed.scheme == "https" else 80)

    status_code: Optional[int] = None
    content_type = ""
    if resp_raw:
        resp_first = resp_raw.splitlines()[0] if resp_raw.splitlines() else ""
        rparts = resp_first.split()
        if len(rparts) >= 2 and rparts[1].isdigit():
            status_code = int(rparts[1])
        resp_headers = _parse_headers(resp_raw)
        content_type = resp_headers.get("content-type", "").split(";")[0].strip()

    dedup_material = f"{method}|{url}|{req_raw[:512]}|{status_code}"
    dedup_key = hashlib.sha256(dedup_material.encode("utf-8", errors="replace")).hexdigest()[:24]
    return BurpHistoryEntry(
        method=method,
        url=url,
        host=host,
        port=port,
        status_code=status_code,
        request_raw=req_raw,
        response_raw=resp_raw,
        content_type=content_type,
        dedup_key=dedup_key,
    )


def _parse_headers(raw_http: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    lines = raw_http.replace("\r\n", "\n").split("\n")
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def _split_history_lines(text: str) -> list[Any]:
    s = text.strip()
    if not s or "access denied by Burp" in s or s == "Reached end of items":
        return []
    # Try whole JSON array or object first
    if s.startswith("["):
        try:
            arr = json.loads(s)
            if isinstance(arr, list):
                return arr
        except json.JSONDecodeError:
            pass
    items: list[Any] = []
    for line in s.splitlines():
        ln = line.strip()
        if not ln or ln == "Reached end of items":
            continue
        if ln.startswith("{"):
            try:
                items.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
    if items:
        return items
    # Fallback: double-newline separated JSON objects
    for chunk in s.split("\n\n"):
        c = chunk.strip()
        if c.startswith("{"):
            try:
                items.append(json.loads(c))
            except json.JSONDecodeError:
                continue
    return items


class BurpMcpClient:
    """Client for PortSwigger Burp Suite MCP extension via mcp-proxy-all.jar."""

    def __init__(self, config: BurpConfig, scope_gate: ScopeGate) -> None:
        self.config = config
        self.scope_gate = scope_gate
        target = urlparse(scope_gate.config.target_url)
        self.default_scheme = target.scheme if target.scheme in {"http", "https"} else "http"
        self.default_port = target.port or (443 if self.default_scheme == "https" else 80)
        self._client: Optional[StdioMcpClient] = None
        self.edition: str = "unknown"

    def start(self) -> None:
        if not check_tcp_port(self.config.mcp_sse_url):
            raise McpError(
                f"Burp MCP server is not listening on {self.config.mcp_sse_url}. "
                "Open Burp Suite and enable the MCP tab on 127.0.0.1:9876."
            )
        if not check_tcp_port(self.config.proxy_url):
            raise McpError(
                f"Burp HTTP proxy is not listening on {self.config.proxy_url}. "
                "Confirm Burp Proxy listener is enabled on 127.0.0.1:8080."
            )
        cmd = [
            self.config.java_bin,
            "-jar",
            self.config.mcp_proxy_jar,
            "--sse-url",
            self.config.mcp_sse_url,
        ]
        self._client = StdioMcpClient(
            cmd,
            name="burp",
            default_timeout=float(self.config.request_timeout_seconds),
        )
        self._client.start()
        if "get_scanner_issues" in self._client.tools:
            self.edition = "professional"
        else:
            self.edition = "community"

        if self.config.auto_disable_intercept and "set_proxy_intercept_state" in self._client.tools:
            try:
                self._client.call_tool("set_proxy_intercept_state", {"intercepting": False}, timeout=10)
            except McpError:
                pass

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    @property
    def tool_names(self) -> set[str]:
        return set(self._client.tools.keys()) if self._client else set()

    def _require(self) -> StdioMcpClient:
        if self._client is None:
            raise RuntimeError("BurpMcpClient not started")
        return self._client

    def fetch_history(self, *, regex: Optional[str] = None, max_items: int = 200) -> list[BurpHistoryEntry]:
        client = self._require()
        entries: list[BurpHistoryEntry] = []
        offset = 0
        page_size = self.config.history_page_size
        while len(entries) < max_items and offset < 2500:
            count = min(page_size, max_items - len(entries))
            if regex and "get_proxy_http_history_regex" in client.tools:
                res = client.call_tool(
                    "get_proxy_http_history_regex",
                    {"regex": regex, "count": count, "offset": offset},
                )
            else:
                res = client.call_tool(
                    "get_proxy_http_history",
                    {"count": count, "offset": offset},
                )
            if res.is_error or "access denied by Burp" in res.text:
                raise McpError(
                    "Burp denied HTTP history access. Approve history reads in Burp's MCP tab."
                )
            raw_items = _split_history_lines(res.text)
            if not raw_items:
                break
            for item in raw_items:
                parsed = _parse_http_history_item(
                    item,
                    default_scheme=self.default_scheme,
                    default_port=self.default_port,
                )
                if parsed is None:
                    continue
                if self.scope_gate.is_host_allowed(parsed.host, parsed.port):
                    entries.append(parsed)
            if len(raw_items) < count:
                break
            offset += len(raw_items)
        return entries

    def fetch_history_contains(self, needle: str, *, count: int = 3) -> list[BurpHistoryEntry]:
        import re

        return self.fetch_history(regex=re.escape(needle), max_items=count)

    def fetch_scanner_issues(self, max_items: int = 100) -> list[dict[str, Any]]:
        """Only available on Burp Suite Professional."""
        client = self._require()
        if "get_scanner_issues" not in client.tools:
            return []
        issues: list[dict[str, Any]] = []
        offset = 0
        while len(issues) < max_items:
            count = min(25, max_items - len(issues))
            res = client.call_tool("get_scanner_issues", {"count": count, "offset": offset})
            if res.is_error:
                break
            raw_items = _split_history_lines(res.text)
            if not raw_items:
                break
            for item in raw_items:
                if isinstance(item, dict):
                    issues.append(item)
            if len(raw_items) < count:
                break
            offset += len(raw_items)
        return issues

    def create_repeater_tab(
        self,
        *,
        tab_name: str,
        target_hostname: str,
        target_port: int,
        uses_https: bool,
        raw_http1_request: str,
    ) -> str:
        self.scope_gate.enforce_host(target_hostname, target_port, context="burp.create_repeater_tab")
        ensure_non_destructive(
            raw_http1_request,
            allow_destructive=self.scope_gate.config.safety.allow_destructive,
            context="burp.create_repeater_tab",
        )
        res = self._require().call_tool(
            "create_repeater_tab",
            {
                "tabName": tab_name[:60],
                "content": raw_http1_request,
                "targetHostname": target_hostname,
                "targetPort": target_port,
                "usesHttps": uses_https,
            },
            raise_on_error=True,
        )
        return res.text or f"Created Burp Repeater tab '{tab_name}'"

    def __enter__(self) -> "BurpMcpClient":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
