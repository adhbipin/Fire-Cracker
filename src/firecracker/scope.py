"""Hard authorization & scope gate, rate limiter, secret redactor, and safety classifier."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from firecracker.config import ScopeConfig


class ScopeViolationError(PermissionError):
    """Raised whenever an action targets a host outside written authorization or window."""


class DestructiveActionBlocked(PermissionError):
    """Raised when an action looks destructive and allow_destructive is False."""


STATE_CHANGING_KEYWORDS = re.compile(
    r"\b("
    r"delete|remove|destroy|drop|truncate|purge|wipe|erase|"
    r"logout|log\s*out|sign\s*out|"
    r"purchase|checkout|buy|pay|charge|billing|subscribe|unsubscribe|"
    r"cancel\s*(order|account|plan|subscription)?|"
    r"transfer|withdraw|send\s*(email|message|money|invite)?|"
    r"reset\s*password|deactivate|disable\s*account|publish|approve|reject"
    r")\b",
    re.IGNORECASE,
)

DESTRUCTIVE_PAYLOAD_PATTERNS = re.compile(
    r"("
    r"\bdrop\s+(table|database|schema|index)\b|"
    r"\btruncate\s+table\b|"
    r"\bdelete\s+from\b|"
    r"\brm\s+-rf\b|"
    r"\bformat\s+[a-z]:|"
    r"\bshutdown\b|"
    r"\bunion\s+all\s+select\b"
    r")",
    re.IGNORECASE,
)

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}

SENSITIVE_JSON_KEYS = re.compile(
    r"^(password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|cookie|authorization|session|sessionid|csrf)$",
    re.IGNORECASE,
)

BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
BASIC_RE = re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/]+=*")
URL_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|api_key|apikey|key|secret|password|passwd|session|sessionid|jwt|auth)=)([^&#\s]+)"
)


def _split_host_port(entry: str) -> tuple[str, Optional[int]]:
    text = entry.strip().lower()
    if text.startswith("[") and "]:" in text:
        host, port_s = text.rsplit(":", 1)
        return host.strip("[]"), int(port_s)
    if text.startswith("[") and text.endswith("]"):
        return text.strip("[]"), None
    if text.count(":") == 1:
        host, port_s = text.split(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return text, None


def host_matches_pattern(host: str, port: Optional[int], pattern: str) -> bool:
    pat_host, pat_port = _split_host_port(pattern)
    norm_host = host.strip().lower().strip("[]")
    if pat_port is not None and port is not None and pat_port != port:
        return False
    if pat_port is not None and port is None:
        return False
    if pat_host.startswith("*."):
        suffix = pat_host[2:]
        return norm_host == suffix or norm_host.endswith("." + suffix)
    return norm_host == pat_host


NEVER_ALLOW_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
}

NEVER_ALLOW_IPS = {
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
    "0.0.0.0",
    "::",
}


def is_never_listed_host(hostname: str) -> bool:
    """ARTEX-style egress never-list blocking cloud metadata and link-local addresses unconditionally."""
    h = hostname.strip().lower().strip("[]")
    if not h:
        return True
    if h in NEVER_ALLOW_HOSTNAMES or h in NEVER_ALLOW_IPS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return True
    except ValueError:
        pass
    return False


def is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


class ScopeGate:
    """Enforces written authorization window and explicit host allowlist."""

    def __init__(self, config: ScopeConfig, *, now_fn=None) -> None:
        self.config = config
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.start_dt, self.end_dt = config.window.parse_bounds()
        # Ensure the primary target_url itself is authorized by authorized_hosts!
        parsed = urlparse(config.target_url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not self.is_host_allowed(parsed.hostname or "", port):
            raise ScopeViolationError(
                f"target_url host '{parsed.hostname}:{port}' is not covered by authorized_hosts "
                f"{config.authorized_hosts}."
            )

    def check_window(self) -> None:
        now = self._now_fn()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        if now < self.start_dt or now > self.end_dt:
            raise ScopeViolationError(
                f"Current UTC time {now.isoformat()} is outside authorized testing window "
                f"[{self.start_dt.isoformat()} .. {self.end_dt.isoformat()}]."
            )

    def is_host_allowed(self, hostname: str, port: Optional[int] = None) -> bool:
        if not hostname:
            return False
        if is_never_listed_host(hostname):
            return False
        if any(host_matches_pattern(hostname, port, pat) for pat in self.config.denied_hosts):
            return False
        return any(host_matches_pattern(hostname, port, pat) for pat in self.config.authorized_hosts)

    def enforce_host(self, hostname: str, port: Optional[int] = None, *, context: str = "") -> None:
        self.check_window()
        if not self.is_host_allowed(hostname, port):
            detail = f" ({context})" if context else ""
            raise ScopeViolationError(
                f"Blocked out-of-scope host '{hostname}:{port}'{detail}. "
                f"Authorized hosts: {self.config.authorized_hosts}"
            )

    def enforce_url(self, url: str, *, context: str = "") -> str:
        self.check_window()
        parsed = urlparse(url.strip())
        if parsed.scheme not in {"http", "https"}:
            raise ScopeViolationError(f"Blocked non-HTTP(S) URL scheme: {url!r}")
        if not parsed.hostname:
            raise ScopeViolationError(f"Blocked URL missing hostname: {url!r}")
        if is_never_listed_host(parsed.hostname):
            raise ScopeViolationError(
                f"Blocked egress never-list host '{parsed.hostname}' (metadata/link-local/unspecified protection)."
            )
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if any(
            host_matches_pattern(
                parsed.hostname,
                port if _split_host_port(pat)[1] is not None else None,
                pat,
            )
            for pat in self.config.denied_hosts
        ):
            raise ScopeViolationError(
                f"Blocked explicitly denied host '{parsed.hostname}:{port}'."
            )
        # Allow default port match even if authorized_hosts omits :80/:443
        matched = any(
            host_matches_pattern(
                parsed.hostname,
                port if _split_host_port(pat)[1] is not None else None,
                pat,
            )
            for pat in self.config.authorized_hosts
        )
        if not matched:
            detail = f" ({context})" if context else ""
            raise ScopeViolationError(
                f"Blocked out-of-scope URL '{url}'{detail}. "
                f"Authorized hosts: {self.config.authorized_hosts}"
            )
        return url.strip()

    def allowed_origins(self) -> list[str]:
        """Origins suitable for Playwright --allowed-origins and OpenCode browse allowedOrigins."""
        origins: list[str] = []
        target = urlparse(self.config.target_url)
        default_scheme = target.scheme
        target_origin = f"{target.scheme}://{target.netloc}"
        origins.append(target_origin)
        for pat in self.config.authorized_hosts:
            pat_host, pat_port = _split_host_port(pat)
            if pat_port is not None:
                entry = f"{default_scheme}://{pat_host}:{pat_port}"
                if entry not in origins:
                    origins.append(entry)
            else:
                for scheme in ("http", "https"):
                    entry = f"{scheme}://{pat_host}"
                    if entry not in origins:
                        origins.append(entry)
        return origins

    def target_uses_loopback(self) -> bool:
        for pat in self.config.authorized_hosts:
            pat_host, _ = _split_host_port(pat)
            if is_loopback_host(pat_host.removeprefix("*.")):
                return True
        parsed = urlparse(self.config.target_url)
        return is_loopback_host(parsed.hostname or "")


class RateLimiter:
    """Thread-safe minimum-interval rate limiter."""

    def __init__(self, max_requests_per_second: float) -> None:
        self.min_interval = 1.0 / max(max_requests_per_second, 0.05)
        self._lock = threading.Lock()
        self._last_ts = 0.0

    def acquire(self) -> float:
        with self._lock:
            now = time.monotonic()
            wait = max(0.0, self._last_ts + self.min_interval - now)
            if wait > 0:
                time.sleep(wait)
            self._last_ts = time.monotonic()
            return wait


class SecretRedactor:
    """Redacts known secret values plus common credential patterns from logs, prompts, and reports."""

    def __init__(self, extra_secrets: Optional[list[str]] = None) -> None:
        self._secrets = sorted(
            {s for s in (extra_secrets or []) if s and len(s) >= 4},
            key=len,
            reverse=True,
        )

    def add_secret(self, value: str) -> None:
        if value and len(value) >= 4 and value not in self._secrets:
            self._secrets.append(value)
            self._secrets.sort(key=len, reverse=True)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret in self._secrets:
            out = out.replace(secret, "[REDACTED]")
        out = BEARER_RE.sub(r"\1[REDACTED]", out)
        out = BASIC_RE.sub(r"\1[REDACTED]", out)
        out = URL_SECRET_RE.sub(r"\1[REDACTED]", out)
        return out

    def redact_http_headers(self, raw_http: str) -> str:
        """Redacts sensitive header values while preserving header names & structural flags (like Cookie attrs)."""
        if not raw_http:
            return raw_http
        if "\r\n\r\n" in raw_http:
            sep = "\r\n\r\n"
            head, body = raw_http.split(sep, 1)
            lines = head.split("\r\n")
            line_sep = "\r\n"
        elif "\n\n" in raw_http:
            sep = "\n\n"
            head, body = raw_http.split(sep, 1)
            lines = head.split("\n")
            line_sep = "\n"
        else:
            sep = ""
            lines = raw_http.splitlines()
            body = ""
            line_sep = "\n"

        redacted_lines: list[str] = []
        for idx, line in enumerate(lines):
            if idx == 0 or ":" not in line:
                redacted_lines.append(self.redact_text(line))
                continue
            name, value = line.split(":", 1)
            lname = name.strip().lower()
            if lname == "set-cookie":
                parts = [p.strip() for p in value.split(";")]
                if parts and "=" in parts[0]:
                    cname, _ = parts[0].split("=", 1)
                    parts[0] = f"{cname}=[REDACTED]"
                redacted_lines.append(f"{name}: {'; '.join(parts)}")
            elif lname == "cookie":
                pairs = []
                for p in value.split(";"):
                    p = p.strip()
                    if "=" in p:
                        cname, _ = p.split("=", 1)
                        pairs.append(f"{cname}=[REDACTED]")
                    elif p:
                        pairs.append(p)
                redacted_lines.append(f"{name}: {'; '.join(pairs)}")
            elif lname in SENSITIVE_HEADER_NAMES:
                redacted_lines.append(f"{name}: [REDACTED]")
            else:
                redacted_lines.append(f"{name}:{self.redact_text(value)}")

        if sep:
            return line_sep.join(redacted_lines) + sep + self.redact_text(body)
        return line_sep.join(redacted_lines)

    def redact_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            return [self.redact_obj(x) for x in obj]
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if isinstance(k, str) and SENSITIVE_JSON_KEYS.match(k):
                    out[k] = "[REDACTED]"
                else:
                    out[k] = self.redact_obj(v)
            return out
        return obj


def is_state_changing_label(text: str) -> bool:
    return bool(text and STATE_CHANGING_KEYWORDS.search(text))


AUTO_CLICK_BLOCKED_KEYWORDS = re.compile(
    r"\b("
    r"sign\s*up|signup|register|create\s*account|join\s*now|new\s*account|"
    r"submit\s*(order|form|request|payment)?|send\s*(message|email|invite|money)?|"
    r"post\s*comment|add\s*comment|book\s*now|confirm\s*(order|payment|delete)?"
    r")\b",
    re.IGNORECASE,
)


def is_blocked_auto_click(text: str) -> bool:
    """Blocks destructive, state-changing, and account-creation labels from autonomous clicks."""
    return bool(text and (STATE_CHANGING_KEYWORDS.search(text) or AUTO_CLICK_BLOCKED_KEYWORDS.search(text)))


def contains_destructive_pattern(text: str) -> bool:
    return bool(text and DESTRUCTIVE_PAYLOAD_PATTERNS.search(text))


def ensure_non_destructive(text: str, *, allow_destructive: bool, context: str = "") -> None:
    if not allow_destructive and contains_destructive_pattern(text):
        detail = f" in {context}" if context else ""
        raise DestructiveActionBlocked(
            f"Blocked potentially destructive content{detail}. "
            "Set allow_destructive=true explicitly only if data mutation is authorized."
        )
