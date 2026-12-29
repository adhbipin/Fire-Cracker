from subprocess import CompletedProcess

from firecracker.config import BrowserConfig, BurpConfig, LlmConfig
from firecracker.launcher import (
    detect_paired_browser_app,
    ensure_browser_ready,
    ensure_burp_ready,
    ensure_ollama_ready,
)


def test_detect_paired_browser_app_matches_edge():
    def fake_run(cmd, **kwargs):
        return CompletedProcess(cmd, 0, stdout="edge-mac  Edge on Mac\n", stderr="")

    def fake_exists(path: str) -> bool:
        return path in {"/usr/local/bin/browse", "/Applications/Microsoft Edge.app", "/Applications/Google Chrome.app"}

    app = detect_paired_browser_app("/usr/local/bin/browse", run_fn=fake_run, exists_fn=fake_exists)
    assert app == "/Applications/Microsoft Edge.app"


def test_ensure_burp_ready_launches_and_waits():
    checks = iter([False, False, False, False, True, True])
    opened = []
    now = [0.0]

    def fake_check(_url: str) -> bool:
        return next(checks, True)

    def fake_open(app: str):
        opened.append(app)
        return True, f"Opened {app}"

    res = ensure_burp_ready(
        BurpConfig(),
        wait_seconds=10,
        check_port_fn=fake_check,
        open_app_fn=fake_open,
        is_running_fn=lambda _: False,
        sleep_fn=lambda dt: now.__setitem__(0, now[0] + dt),
        clock_fn=lambda: now[0],
    )
    assert res["ready"] is True
    assert res["launched"] is True
    assert opened == ["/Applications/Burp Suite.app"]


def test_ensure_burp_ready_noop_when_already_open():
    opened = []
    res = ensure_burp_ready(
        BurpConfig(),
        check_port_fn=lambda _: True,
        open_app_fn=lambda app: (opened.append(app) or (True, "ok")),
    )
    assert res["ready"] is True
    assert res["launched"] is False
    assert opened == []


def test_ensure_browser_ready_opens_paired_browser_for_opencode_browse():
    states = iter([{"connected": False}, {"connected": False}, {"connected": True}])
    opened = []
    now = [0.0]

    res = ensure_browser_ready(
        BrowserConfig(backend="opencode_browse"),
        wait_seconds=10,
        browse_status_fn=lambda _: next(states, {"connected": True}),
        detect_app_fn=lambda _: "/Applications/Microsoft Edge.app",
        open_app_fn=lambda app: (opened.append(app) or (True, f"Opened {app}")),
        sleep_fn=lambda dt: now.__setitem__(0, now[0] + dt),
        clock_fn=lambda: now[0],
    )
    assert res["ready"] is True
    assert res["launched"] is True
    assert opened == ["/Applications/Microsoft Edge.app"]


def test_ensure_browser_ready_playwright_is_automatic():
    res = ensure_browser_ready(BrowserConfig(backend="playwright"))
    assert res["ready"] is True
    assert res["launched"] is False


def test_ensure_ollama_ready_opens_app_when_offline():
    checks = iter([False, True])
    opened = []
    now = [0.0]
    res = ensure_ollama_ready(
        LlmConfig(provider="ollama"),
        wait_seconds=10,
        check_port_fn=lambda _: next(checks, True),
        open_app_fn=lambda app: (opened.append(app) or (True, f"Opened {app}")),
        sleep_fn=lambda dt: now.__setitem__(0, now[0] + dt),
        clock_fn=lambda: now[0],
    )
    assert res["ready"] is True
    assert res["launched"] is True
    assert opened == ["/Applications/Ollama.app"]
