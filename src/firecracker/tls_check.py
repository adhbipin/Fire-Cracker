"""Read-only TLS/certificate and HTTP-to-HTTPS redirect hygiene checks (Category H)."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

from firecracker.scope import ScopeGate


@dataclass
class TlsAssessment:
    target_url: str
    is_https: bool
    host: str
    port: int
    cert_valid: Optional[bool] = None
    cert_error: str = ""
    cert_subject: str = ""
    cert_issuer: str = ""
    cert_not_after: str = ""
    days_until_expiry: Optional[int] = None
    hostname_match: Optional[bool] = None
    negotiated_protocol: str = ""
    negotiated_cipher: str = ""
    outdated_protocols_accepted: list[str] = field(default_factory=list)
    testssl_weak_ciphers: Optional[list[str]] = None
    http_redirects_to_https: Optional[bool] = None
    http_redirect_location: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "is_https": self.is_https,
            "host": self.host,
            "port": self.port,
            "cert_valid": self.cert_valid,
            "cert_error": self.cert_error,
            "cert_subject": self.cert_subject,
            "cert_issuer": self.cert_issuer,
            "cert_not_after": self.cert_not_after,
            "days_until_expiry": self.days_until_expiry,
            "hostname_match": self.hostname_match,
            "negotiated_protocol": self.negotiated_protocol,
            "negotiated_cipher": self.negotiated_cipher,
            "outdated_protocols_accepted": self.outdated_protocols_accepted,
            "testssl_weak_ciphers": self.testssl_weak_ciphers,
            "http_redirects_to_https": self.http_redirects_to_https,
            "http_redirect_location": self.http_redirect_location,
            "notes": self.notes,
        }


def _try_outdated_tls(host: str, port: int, timeout: float = 4.0) -> list[str]:
    """Checks whether the remote endpoint accepts TLS 1.0 or TLS 1.1 (best effort per OpenSSL build)."""
    accepted: list[str] = []
    for label, version in (
        ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
    ):
        if version is None:
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    if ssock.version():
                        accepted.append(label)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return accepted


def inspect_tls_and_redirect(
    target_url: str,
    scope_gate: ScopeGate,
    *,
    timeout: float = 10.0,
) -> TlsAssessment:
    """Performs a direct, read-only TLS handshake check against the real target certificate."""
    safe_url = scope_gate.enforce_url(target_url, context="tls_check")
    parsed = urlparse(safe_url)
    host = parsed.hostname or ""
    is_https = parsed.scheme == "https"
    port = parsed.port or (443 if is_https else 80)

    result = TlsAssessment(target_url=safe_url, is_https=is_https, host=host, port=port)
    if not is_https:
        result.notes.append("Target URL uses plaintext HTTP rather than HTTPS.")
        return result

    scope_gate.enforce_host(host, port, context="tls_check.handshake")

    # 1. Validated TLS handshake (use certifi CA bundle on macOS python.org builds)
    cafile: Optional[str] = None
    try:
        import certifi

        cafile = certifi.where()
    except ImportError:
        cafile = None
    last_os_err: Optional[OSError] = None
    for attempt in range(2):
        try:
            ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
                    result.cert_valid = True
                    result.hostname_match = True
                    result.negotiated_protocol = str(ssock.version() or "")
                    cipher = ssock.cipher()
                    result.negotiated_cipher = f"{cipher[0]} ({cipher[2]} bits)" if cipher else ""
                    subj = dict(x[0] for x in cert.get("subject", ()))
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    result.cert_subject = str(subj.get("commonName") or "")
                    result.cert_issuer = str(issuer.get("commonName") or issuer.get("organizationName") or "")
                    not_after = cert.get("notAfter")
                    if not_after:
                        result.cert_not_after = str(not_after)
                        expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=timezone.utc
                        )
                        result.days_until_expiry = (expiry_dt - datetime.now(timezone.utc)).days
            last_os_err = None
            break
        except ssl.SSLCertVerificationError as exc:
            result.cert_valid = False
            result.cert_error = str(exc)
            if "hostname" in str(exc).lower() or "match" in str(exc).lower():
                result.hostname_match = False
            last_os_err = None
            break
        except OSError as exc:
            last_os_err = exc
    if last_os_err is not None:
        result.cert_error = str(last_os_err)
        result.notes.append(f"Direct TLS connection failed: {last_os_err}")
        return result

    # 2. Best-effort check for outdated TLS 1.0 / 1.1 acceptance
    result.outdated_protocols_accepted = _try_outdated_tls(host, port, timeout=min(timeout, 4.0))

    # 2b. Optional testssl.sh cipher audit when installed on this machine
    result.testssl_weak_ciphers = _run_optional_testssl(host, port)

    # 3. Single non-following HTTP -> HTTPS redirect check (only when standard port 443)
    if port == 443:
        http_url = f"http://{host}{parsed.path or '/'}"
        try:
            if scope_gate.is_host_allowed(host, 80):
                with httpx.Client(follow_redirects=False, timeout=timeout, verify=cafile or True) as client:
                    resp = client.get(http_url)
                    loc = resp.headers.get("location", "")
                    result.http_redirect_location = loc
                    result.http_redirects_to_https = (
                        resp.status_code in (301, 302, 303, 307, 308)
                        and loc.lower().startswith("https://")
                    )
        except httpx.HTTPError as exc:
            result.notes.append(f"HTTP redirect probe skipped/unreachable: {exc}")

    return result


def _run_optional_testssl(host: str, port: int, timeout: int = 45) -> Optional[list[str]]:
    import json
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path

    bin_path = shutil.which("testssl.sh") or shutil.which("testssl")
    if not bin_path:
        return None
    try:
        with tempfile.TemporaryDirectory(prefix="fc-testssl-") as tmp:
            out_file = Path(tmp) / "out.json"
            subprocess.run(
                [bin_path, "--quiet", "--fast", "--cipher-per-proto", "--jsonfile", str(out_file), f"{host}:{port}"],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if not out_file.is_file():
                return None
            data = json.loads(out_file.read_text(encoding="utf-8", errors="ignore"))
            weak: list[str] = []
            for entry in data if isinstance(data, list) else []:
                sev = str(entry.get("severity") or "").upper()
                if sev in {"HIGH", "CRITICAL", "MEDIUM"} and "cipher" in str(entry.get("id") or "").lower():
                    weak.append(f"{entry.get('id')}: {entry.get('finding', '')[:80]}")
            return weak
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
