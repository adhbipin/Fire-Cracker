from datetime import datetime, timezone

import pytest

from firecracker.config import ScopeConfig, WindowConfig, load_scope_config, write_default_scope
from firecracker.scope import (
    DestructiveActionBlocked,
    ScopeGate,
    ScopeViolationError,
    SecretRedactor,
    ensure_non_destructive,
    is_state_changing_label,
)


def _make_cfg(**overrides):
    data = {
        "target_url": "https://app.example.com",
        "authorized_hosts": ["app.example.com", "*.staging.example.com"],
        "authorization_ref": "ENG-2026-001",
        "window": {"start": "2026-01-01", "end": "2026-12-31"},
    }
    data.update(overrides)
    return ScopeConfig.model_validate(data)


def test_wildcard_all_rejected():
    with pytest.raises(Exception):
        _make_cfg(authorized_hosts=["*"])


def test_placeholder_auth_ref_rejected():
    with pytest.raises(Exception):
        _make_cfg(authorization_ref="REPLACE_WITH_SIGNED_AUTH")


def test_scope_gate_enforces_hosts_and_window():
    cfg = _make_cfg()
    gate = ScopeGate(cfg, now_fn=lambda: datetime(2026, 6, 1, tzinfo=timezone.utc))
    assert gate.enforce_url("https://app.example.com/login").startswith("https://app.example.com")
    assert gate.is_host_allowed("api.staging.example.com", 443)
    with pytest.raises(ScopeViolationError):
        gate.enforce_url("https://evil.example.org/steal")
    with pytest.raises(ScopeViolationError):
        gate.enforce_url("file:///etc/passwd")

    expired = ScopeGate(cfg, now_fn=lambda: datetime(2027, 2, 1, tzinfo=timezone.utc))
    with pytest.raises(ScopeViolationError):
        expired.enforce_url("https://app.example.com/")


def test_secret_redactor_headers_and_json():
    red = SecretRedactor(["supersecretpassword"])
    raw = (
        "GET /profile?token=abc123 HTTP/1.1\r\n"
        "Host: app.example.com\r\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\r\n"
        "Cookie: session=mycookieval; theme=dark\r\n"
        "Set-Cookie: sid=xyz; HttpOnly; SameSite=Lax\r\n\r\n"
        "note=supersecretpassword"
    )
    out = red.redact_http_headers(raw)
    assert "abc123" not in out
    assert "eyJhbGciOiJIUzI1NiJ9" not in out
    assert "mycookieval" not in out
    assert "xyz" not in out
    assert "supersecretpassword" not in out
    assert "HttpOnly; SameSite=Lax" in out
    assert red.redact_obj({"password": "123", "ok": "hello"}) == {
        "password": "[REDACTED]",
        "ok": "hello",
    }


def test_state_changing_and_destructive_guards():
    from firecracker.scope import is_blocked_auto_click

    assert is_state_changing_label("Delete Account")
    assert is_state_changing_label("/logout")
    assert not is_state_changing_label("/about")
    assert is_blocked_auto_click("Create Account")
    assert is_blocked_auto_click("Sign Up")
    assert is_blocked_auto_click("Register")
    assert is_blocked_auto_click("Submit Order")
    assert is_blocked_auto_click("Delete Item")
    assert not is_blocked_auto_click("About Us")
    assert not is_blocked_auto_click("Login")
    assert not is_blocked_auto_click("Documentation")
    with pytest.raises(DestructiveActionBlocked):
        ensure_non_destructive("DROP TABLE users;", allow_destructive=False)


def test_write_and_load_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    write_default_scope(
        p,
        target_url="http://127.0.0.1:8888",
        authorization_ref="local test",
        start_date="2026-01-01",
        end_date="2026-12-31",
    )
    cfg = load_scope_config(p)
    assert cfg.authorized_hosts == ["127.0.0.1:8888"]
    assert cfg.browser.ignore_https_errors is True
    gate = ScopeGate(cfg, now_fn=lambda: datetime(2026, 6, 1, tzinfo=timezone.utc))
    assert gate.target_uses_loopback()

    p2 = tmp_path / "scope-no-burp.yaml"
    write_default_scope(
        p2,
        target_url="https://app.example.com",
        authorization_ref="test",
        start_date="2026-01-01",
        end_date="2026-12-31",
        burp_enabled=False,
    )
    assert load_scope_config(p2).browser.ignore_https_errors is False


def test_playwright_command_passes_ignore_https_errors(tmp_path):
    from firecracker.browser import PlaywrightMcpBrowser

    cfg = _make_cfg()
    cfg.browser.ignore_https_errors = True
    gate = ScopeGate(cfg, now_fn=lambda: datetime(2026, 6, 1, tzinfo=timezone.utc))
    b = PlaywrightMcpBrowser(
        cfg.browser,
        gate,
        proxy_url="http://127.0.0.1:8080",
        output_dir=tmp_path,
    )
    cmd = b._build_command(tmp_path)
    assert "--ignore-https-errors" in cmd
    assert "--proxy-server=http://127.0.0.1:8080" in cmd
    assert "--timeout-navigation=30000" in cmd
