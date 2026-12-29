"""Auto-launcher that opens Burp Suite, the paired browser, and Ollama if closed."""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional

from firecracker.browser import check_opencode_browse_status
from firecracker.burp import check_tcp_port
from firecracker.config import BrowserConfig, BurpConfig, LlmConfig, ScopeConfig

DEFAULT_BURP_APP = "/Applications/Burp Suite.app"
DEFAULT_OLLAMA_APP = "/Applications/Ollama.app"

BROWSER_APP_CANDIDATES: list[tuple[str, str]] = [
    ("edge", "/Applications/Microsoft Edge.app"),
    ("chrome", "/Applications/Google Chrome.app"),
    ("brave", "/Applications/Brave Browser.app"),
    ("firefox", "/Applications/Firefox.app"),
    ("arc", "/Applications/Arc.app"),
]


def _default_open_app(app_path_or_name: str) -> tuple[bool, str]:
    if sys.platform != "darwin":
        return False, f"Auto-launch is only implemented for macOS (requested: {app_path_or_name})."
    target = Path(app_path_or_name)
    cmd = ["open", "-a", str(target) if target.exists() else app_path_or_name]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip() or f"open exited {proc.returncode}"
        return True, f"Launched {app_path_or_name}"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def _default_is_process_running(pattern: str) -> bool:
    if sys.platform != "darwin":
        return False
    try:
        proc = subprocess.run(["pgrep", "-f", pattern], capture_output=True, text=True, timeout=5)
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def detect_paired_browser_app(
    browse_bin: str,
    *,
    run_fn: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    exists_fn: Optional[Callable[[str], bool]] = None,
) -> Optional[str]:
    """Detects the macOS browser app paired with OpenCode `browse` (falls back to first installed)."""
    runner = run_fn or subprocess.run
    exists = exists_fn or (lambda p: Path(p).exists())

    pair_text = ""
    if browse_bin and exists(browse_bin):
        try:
            proc = runner([browse_bin, "pair", "--list"], capture_output=True, text=True, timeout=8)
            pair_text = (proc.stdout or "").lower()
        except (OSError, subprocess.SubprocessError):
            pair_text = ""

    for keyword, app_path in BROWSER_APP_CANDIDATES:
        if keyword in pair_text and exists(app_path):
            return app_path

    for _, app_path in BROWSER_APP_CANDIDATES:
        if exists(app_path):
            return app_path
    return None


def _start_browse_relay_if_needed(browse_bin: str, status: dict[str, Any]) -> None:
    relay = status.get("relay") or {}
    if relay.get("running") or not Path(browse_bin).exists():
        return
    # Briefly invoke `browse status`? Relay starts lazily when MCP connects; keep non-blocking.
    return


def ensure_burp_ready(
    config: BurpConfig,
    *,
    emit: Optional[Callable[[str], None]] = None,
    wait_seconds: int = 90,
    burp_app: str = DEFAULT_BURP_APP,
    check_port_fn: Callable[[str], bool] = check_tcp_port,
    open_app_fn: Callable[[str], tuple[bool, str]] = _default_open_app,
    is_running_fn: Callable[[str], bool] = _default_is_process_running,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    log = emit or (lambda m: None)
    proxy_up = check_port_fn(config.proxy_url)
    mcp_up = check_port_fn(config.mcp_sse_url)
    if proxy_up and mcp_up:
        return {"service": "burp", "ready": True, "launched": False, "proxy_up": True, "mcp_up": True}

    launched = False
    if not is_running_fn("Burp Suite.app"):
        log("Burp Suite is not running — opening Burp Suite...")
        ok, msg = open_app_fn(burp_app)
        launched = ok
        log(msg if ok else f"[warn] Could not open Burp Suite: {msg}")
    else:
        log("Burp Suite process is running; waiting for Proxy (8080) and MCP (9876) listeners...")

    deadline = clock_fn() + max(1, wait_seconds)
    while clock_fn() < deadline:
        proxy_up = check_port_fn(config.proxy_url)
        mcp_up = check_port_fn(config.mcp_sse_url)
        if proxy_up and mcp_up:
            log("Burp Suite Proxy and MCP listeners are ready.")
            return {
                "service": "burp",
                "ready": True,
                "launched": launched,
                "proxy_up": True,
                "mcp_up": True,
            }
        sleep_fn(1.5)

    missing = []
    if not proxy_up:
        missing.append(f"Proxy {config.proxy_url}")
    if not mcp_up:
        missing.append(f"MCP {config.mcp_sse_url}")
    note = (
        f"Timed out waiting for Burp Suite ({', '.join(missing)}). "
        "Finish Burp's startup dialog if open and confirm Proxy + MCP tab are enabled."
    )
    log(f"[warn] {note}")
    return {
        "service": "burp",
        "ready": False,
        "launched": launched,
        "proxy_up": proxy_up,
        "mcp_up": mcp_up,
        "message": note,
    }


def ensure_ollama_ready(
    config: LlmConfig,
    *,
    emit: Optional[Callable[[str], None]] = None,
    wait_seconds: int = 30,
    ollama_app: str = DEFAULT_OLLAMA_APP,
    check_port_fn: Callable[[str], bool] = check_tcp_port,
    open_app_fn: Callable[[str], tuple[bool, str]] = _default_open_app,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    log = emit or (lambda m: None)
    if config.provider != "ollama":
        return {"service": "ollama", "ready": True, "launched": False, "skipped": True}
    if check_port_fn(config.base_url):
        return {"service": "ollama", "ready": True, "launched": False}

    log("Ollama is not running — opening Ollama...")
    launched = False
    if Path(ollama_app).exists():
        ok, msg = open_app_fn(ollama_app)
        launched = ok
        log(msg if ok else f"[warn] Could not open Ollama.app: {msg}")
    elif shutil.which("ollama"):
        try:
            subprocess.Popen(
                ["ollama", "serve"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            launched = True
            log("Started `ollama serve` in the background.")
        except OSError as exc:
            log(f"[warn] Could not start `ollama serve`: {exc}")

    deadline = clock_fn() + max(1, wait_seconds)
    while clock_fn() < deadline:
        if check_port_fn(config.base_url):
            log("Ollama API is ready.")
            return {"service": "ollama", "ready": True, "launched": launched}
        sleep_fn(1.0)

    msg = f"Timed out waiting for Ollama at {config.base_url}."
    log(f"[warn] {msg}")
    return {"service": "ollama", "ready": False, "launched": launched, "message": msg}


def ensure_browser_ready(
    config: BrowserConfig,
    *,
    emit: Optional[Callable[[str], None]] = None,
    wait_seconds: int = 45,
    browse_status_fn: Callable[[str], dict[str, Any]] = check_opencode_browse_status,
    detect_app_fn: Callable[[str], Optional[str]] = detect_paired_browser_app,
    open_app_fn: Callable[[str], tuple[bool, str]] = _default_open_app,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    log = emit or (lambda m: None)
    if config.backend == "playwright":
        # Playwright MCP manages launching its own isolated Firefox instance automatically.
        log("Browser backend is Playwright — Firefox launches automatically when the scan starts.")
        return {"service": "browser", "backend": "playwright", "ready": True, "launched": False}

    status = browse_status_fn(config.browse_bin)
    if status.get("connected"):
        return {"service": "browser", "backend": config.backend, "ready": True, "launched": False}

    if config.backend == "auto" and not Path(config.browse_bin).exists():
        return {"service": "browser", "backend": "auto", "ready": True, "launched": False}

    app_path = detect_app_fn(config.browse_bin)
    if not app_path:
        msg = "No supported browser app found to open for OpenCode `browse`."
        log(f"[warn] {msg}")
        return {"service": "browser", "backend": config.backend, "ready": False, "launched": False, "message": msg}

    log(f"OpenCode browse is offline — opening {Path(app_path).name}...")
    _start_browse_relay_if_needed(config.browse_bin, status)
    ok, msg = open_app_fn(app_path)
    launched = ok
    log(msg if ok else f"[warn] Could not open browser: {msg}")

    deadline = clock_fn() + max(1, wait_seconds)
    while clock_fn() < deadline:
        status = browse_status_fn(config.browse_bin)
        if status.get("connected"):
            log("OpenCode `browse` browser extension connected.")
            return {
                "service": "browser",
                "backend": config.backend,
                "ready": True,
                "launched": launched,
                "browser_app": app_path,
            }
        sleep_fn(1.5)

    hint = status.get("nextStep") or "Open the browser profile with the browse extension enabled."
    note = f"Opened {Path(app_path).name}, waiting for browse extension connection: {hint}"
    log(f"[warn] {note}")
    return {
        "service": "browser",
        "backend": config.backend,
        "ready": False,
        "launched": launched,
        "browser_app": app_path,
        "message": note,
    }


def ensure_services_ready(
    config: ScopeConfig,
    *,
    emit: Optional[Callable[[str], None]] = None,
    use_llm: bool = True,
    burp_wait_seconds: int = 90,
    browser_wait_seconds: int = 45,
    ollama_wait_seconds: int = 30,
) -> dict[str, Any]:
    """Ensures Burp Suite, Ollama, and the configured browser are open and ready before scanning."""
    results: dict[str, Any] = {}
    if use_llm and config.llm.provider == "ollama":
        results["ollama"] = ensure_ollama_ready(
            config.llm, emit=emit, wait_seconds=ollama_wait_seconds
        )
    if config.burp.enabled:
        results["burp"] = ensure_burp_ready(
            config.burp, emit=emit, wait_seconds=burp_wait_seconds
        )
    results["browser"] = ensure_browser_ready(
        config.browser, emit=emit, wait_seconds=browser_wait_seconds
    )
    return results
