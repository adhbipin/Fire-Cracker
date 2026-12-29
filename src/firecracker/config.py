"""Pydantic configuration schema for scope.yaml — single source of truth."""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator


class WindowConfig(BaseModel):
    start: str = Field(..., description="ISO date (YYYY-MM-DD) or timezone-aware datetime")
    end: str = Field(..., description="ISO date (YYYY-MM-DD) or timezone-aware datetime")

    def parse_bounds(self) -> tuple[datetime, datetime]:
        return _parse_bound(self.start, is_end=False), _parse_bound(self.end, is_end=True)


def _parse_bound(raw: str, *, is_end: bool) -> datetime:
    text = raw.strip()
    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        d = date.fromisoformat(text)
        if is_end:
            return datetime(d.year, d.month, d.day, 23, 59, 59, 999999, tzinfo=timezone.utc)
        return datetime(d.year, d.month, d.day, 0, 0, 0, tzinfo=timezone.utc)
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class AuthConfig(BaseModel):
    enabled: bool = False
    login_url: Optional[str] = None
    username_env: str = "FIRECRACKER_USER"
    password_env: str = "FIRECRACKER_PASS"
    username_selector: Optional[str] = None
    password_selector: Optional[str] = None
    submit_selector: Optional[str] = None


class RateLimitConfig(BaseModel):
    max_requests_per_second: float = Field(default=2.0, gt=0, le=50)
    max_concurrent: int = Field(default=1, ge=1, le=10)


class BudgetConfig(BaseModel):
    max_steps: int = Field(default=25, ge=1, le=500)
    max_pages: int = Field(default=15, ge=1, le=500)
    max_duration_seconds: int = Field(default=600, ge=10, le=14400)
    stop_after_idle_steps: int = Field(default=6, ge=1, le=50)


class SafetyConfig(BaseModel):
    mode: Literal["passive", "guarded_active"] = "passive"
    non_destructive: bool = True
    human_confirm_active: bool = True
    human_confirm_state_changes: bool = True
    allow_form_submission: bool = False
    allow_active_requests: bool = False
    allow_destructive: bool = False


class BrowserConfig(BaseModel):
    backend: Literal["playwright", "opencode_browse", "auto"] = "playwright"
    playwright_node: str = "/opt/homebrew/bin/node"
    playwright_bin: str = "/opt/homebrew/bin/playwright-mcp"
    browser_type: Literal["firefox", "chrome", "chromium", "webkit"] = "firefox"
    headless: bool = True
    ignore_https_errors: bool = False
    browse_bin: str = "/Users/bipin/.local/bin/browse"
    browse_group: str = "firecracker"
    allow_localhost_proxy: bool = True
    action_timeout_seconds: int = Field(default=60, ge=5, le=300)


class BurpConfig(BaseModel):
    enabled: bool = True
    proxy_url: str = "http://127.0.0.1:8080"
    mcp_sse_url: str = "http://127.0.0.1:9876"
    java_bin: str = "/usr/bin/java"
    mcp_proxy_jar: str = "/Users/bipin/mcp-server/libs/mcp-proxy-all.jar"
    verify_proxy_capture: bool = True
    auto_disable_intercept: bool = False
    history_page_size: int = Field(default=25, ge=1, le=100)
    request_timeout_seconds: int = Field(default=45, ge=5, le=300)


class LlmConfig(BaseModel):
    provider: Literal["ollama", "openrouter"] = "ollama"
    base_url: str = "http://127.0.0.1:11434"
    model: Optional[str] = None
    api_key_env: str = "OPENROUTER_API_KEY"
    tool_mode: Literal["auto", "json", "tools"] = "auto"
    temperature: float = Field(default=0.1, ge=0.0, le=1.5)
    timeout_seconds: int = Field(default=120, ge=10, le=600)
    context_chars_budget: int = Field(default=14000, ge=2000, le=200000)
    use_llm_for_report: bool = True


class StorageConfig(BaseModel):
    db_path: str = "evidence/firecracker.db"
    evidence_dir: str = "evidence"
    reports_dir: str = "reports"


class ScopeConfig(BaseModel):
    target_url: str
    authorized_hosts: list[str]
    denied_hosts: list[str] = Field(default_factory=list)
    authorization_ref: str
    notes: str = ""
    source_dir: Optional[str] = None
    skills: list[str] = Field(default_factory=list)
    auto_launch: bool = True
    window: WindowConfig
    auth: AuthConfig = Field(default_factory=AuthConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    browser: BrowserConfig = Field(default_factory=BrowserConfig)
    burp: BurpConfig = Field(default_factory=BurpConfig)
    llm: LlmConfig = Field(default_factory=LlmConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, v: str) -> str:
        from urllib.parse import urlparse

        parsed = urlparse(v.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"target_url must be a valid http/https URL, got: {v!r}")
        return v.strip()

    @field_validator("authorized_hosts")
    @classmethod
    def validate_hosts(cls, hosts: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in hosts:
            host = raw.strip().lower()
            if not host:
                continue
            if host in {"*", "*.*", "http://*", "https://*"}:
                raise ValueError("Wildcard-all host '*' is forbidden in authorized_hosts.")
            if "://" in host:
                raise ValueError(f"authorized_hosts entries must be hostnames (not URLs): {raw!r}")
            if "/" in host:
                raise ValueError(f"authorized_hosts entries must not contain paths: {raw!r}")
            cleaned.append(host)
        if not cleaned:
            raise ValueError("authorized_hosts must contain at least one explicit host.")
        return cleaned

    @field_validator("authorization_ref")
    @classmethod
    def validate_auth_ref(cls, v: str) -> str:
        text = v.strip()
        if not text or text.upper().startswith("REPLACE_WITH_"):
            raise ValueError(
                "authorization_ref must describe your real written authorization or owned asset."
            )
        return text

    @model_validator(mode="after")
    def validate_window_order(self) -> "ScopeConfig":
        start_dt, end_dt = self.window.parse_bounds()
        if end_dt < start_dt:
            raise ValueError("window.end must not be earlier than window.start.")
        return self


def load_scope_config(path: str | Path) -> ScopeConfig:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Scope file not found: {p}")
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Scope file must contain a YAML mapping: {p}")
    return ScopeConfig.model_validate(data)


def write_default_scope(
    path: str | Path,
    *,
    target_url: str,
    authorization_ref: str,
    start_date: str,
    end_date: str,
    backend: str = "playwright",
    model: Optional[str] = None,
    burp_enabled: bool = True,
) -> Path:
    from urllib.parse import urlparse

    parsed = urlparse(target_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid target URL: {target_url}")
    host_entry = parsed.hostname.lower()
    if parsed.port and parsed.port not in (80, 443):
        host_entry = f"{host_entry}:{parsed.port}"

    cfg = {
        "target_url": target_url,
        "authorized_hosts": [host_entry],
        "authorization_ref": authorization_ref,
        "notes": "Generated by firecracker init. Verify scope & written authorization before scanning.",
        "window": {"start": start_date, "end": end_date},
        "auth": {
            "enabled": False,
            "login_url": None,
            "username_env": "FIRECRACKER_USER",
            "password_env": "FIRECRACKER_PASS",
        },
        "rate_limit": {"max_requests_per_second": 2.0, "max_concurrent": 1},
        "budget": {
            "max_steps": 25,
            "max_pages": 15,
            "max_duration_seconds": 600,
            "stop_after_idle_steps": 6,
        },
        "safety": {
            "mode": "passive",
            "non_destructive": True,
            "human_confirm_active": True,
            "human_confirm_state_changes": True,
            "allow_form_submission": False,
            "allow_active_requests": False,
            "allow_destructive": False,
        },
        "browser": {
            "backend": backend,
            "browser_type": "firefox",
            "headless": True,
            # Isolated Playwright profiles do not contain Burp's local CA cert;
            # enable ignore_https_errors by default when proxying HTTPS through Burp.
            "ignore_https_errors": burp_enabled,
            "allow_localhost_proxy": True,
        },
        "burp": {
            "enabled": burp_enabled,
            "proxy_url": "http://127.0.0.1:8080",
            "mcp_sse_url": "http://127.0.0.1:9876",
            "verify_proxy_capture": True,
            "auto_disable_intercept": False,
        },
        "llm": {
            "provider": "ollama",
            "base_url": "http://127.0.0.1:11434",
            "model": model,
            "tool_mode": "auto",
            "temperature": 0.1,
            "use_llm_for_report": True,
        },
        "storage": {
            "db_path": "evidence/firecracker.db",
            "evidence_dir": "evidence",
            "reports_dir": "reports",
        },
    }
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return out
