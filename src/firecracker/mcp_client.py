"""Minimal zero-dependency JSON-RPC 2.0 stdio MCP client."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Optional


class McpError(RuntimeError):
    """Raised on MCP transport, protocol, timeout, or tool execution errors."""


@dataclass
class McpToolResult:
    text: str
    is_error: bool
    raw: dict[str, Any]


class StdioMcpClient:
    """Thread-safe newline-delimited JSON-RPC 2.0 MCP client over stdio."""

    def __init__(
        self,
        command: list[str],
        *,
        name: str = "mcp",
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        default_timeout: float = 60.0,
        protocol_version: str = "2025-06-18",
    ) -> None:
        self.command = command
        self.name = name
        self.cwd = cwd
        self.env = env
        self.default_timeout = default_timeout
        self.protocol_version = protocol_version
        self._proc: Optional[subprocess.Popen[str]] = None
        self._write_lock = threading.Lock()
        self._id_counter = 0
        self._responses: dict[int, queue.Queue[dict[str, Any]]] = {}
        self._resp_lock = threading.Lock()
        self._stderr_tail: deque[str] = deque(maxlen=40)
        self._closed = False
        self._tools: dict[str, dict[str, Any]] = {}
        self._server_info: dict[str, Any] = {}

    @property
    def tools(self) -> dict[str, dict[str, Any]]:
        return self._tools

    @property
    def server_info(self) -> dict[str, Any]:
        return self._server_info

    @property
    def stderr_summary(self) -> str:
        return "\n".join(self._stderr_tail).strip()

    def start(self) -> "StdioMcpClient":
        try:
            self._proc = subprocess.Popen(
                self.command,
                cwd=self.cwd,
                env=self.env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            raise McpError(f"[{self.name}] failed to start {self.command}: {exc}") from exc

        self._closed = False
        threading.Thread(target=self._read_stdout, daemon=True, name=f"mcp-{self.name}-out").start()
        threading.Thread(target=self._read_stderr, daemon=True, name=f"mcp-{self.name}-err").start()

        init = self.request(
            "initialize",
            {
                "protocolVersion": self.protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "firecracker", "version": "0.1.0"},
            },
            timeout=self.default_timeout,
        )
        self._server_info = init.get("serverInfo", {})
        self.notify("notifications/initialized")
        self.refresh_tools()
        return self

    def refresh_tools(self) -> dict[str, dict[str, Any]]:
        res = self.request("tools/list", {}, timeout=self.default_timeout)
        tools = {}
        for item in res.get("tools", []):
            if isinstance(item, dict) and "name" in item:
                tools[str(item["name"])] = item
        self._tools = tools
        return tools

    def call_tool(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
        raise_on_error: bool = False,
    ) -> McpToolResult:
        res = self.request(
            "tools/call",
            {"name": tool_name, "arguments": arguments or {}},
            timeout=timeout or self.default_timeout,
        )
        parts: list[str] = []
        for block in res.get("content", []) or []:
            if isinstance(block, dict):
                if block.get("type") == "text":
                    parts.append(str(block.get("text", "")))
                elif block.get("type") == "image":
                    parts.append(f"[image:{block.get('mimeType', 'image/png')}]")
                else:
                    parts.append(json.dumps(block))
            else:
                parts.append(str(block))
        text = "\n".join(parts)
        is_err = bool(res.get("isError", False))
        if is_err and raise_on_error:
            raise McpError(f"[{self.name}] tool '{tool_name}' error: {text[:400]}")
        return McpToolResult(text=text, is_error=is_err, raw=res)

    def notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def request(
        self,
        method: str,
        params: Optional[dict[str, Any]] = None,
        *,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        if self._proc is None or self._proc.poll() is not None:
            raise McpError(
                f"[{self.name}] process is not running. stderr: {self.stderr_summary[:400]}"
            )
        with self._resp_lock:
            self._id_counter += 1
            req_id = self._id_counter
            q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=1)
            self._responses[req_id] = q

        self._send({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
        wait_s = timeout if timeout is not None else self.default_timeout
        try:
            msg = q.get(timeout=wait_s)
        except queue.Empty as exc:
            with self._resp_lock:
                self._responses.pop(req_id, None)
            hint = f" stderr: {self.stderr_summary[:300]}" if self.stderr_summary else ""
            raise McpError(f"[{self.name}] timed out after {wait_s:.0f}s on {method}.{hint}") from exc

        if "__eof__" in msg:
            hint = f" stderr: {self.stderr_summary[:300]}" if self.stderr_summary else ""
            raise McpError(f"[{self.name}] closed stdout while awaiting {method}.{hint}")
        if "error" in msg:
            err = msg["error"]
            detail = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            raise McpError(f"[{self.name}] {method} failed: {detail[:400]}")
        result = msg.get("result", {})
        return result if isinstance(result, dict) else {"value": result}

    def _send(self, payload: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise McpError(f"[{self.name}] stdin unavailable")
        line = json.dumps(payload) + "\n"
        with self._write_lock:
            try:
                self._proc.stdin.write(line)
                self._proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                raise McpError(f"[{self.name}] failed writing to stdin: {exc}") from exc

    def _read_stdout(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for raw_line in self._proc.stdout:
                line = raw_line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                # Handle server-initiated requests (e.g. ping)
                if "method" in msg and "id" in msg:
                    if msg["method"] == "ping":
                        try:
                            self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
                        except McpError:
                            return
                    continue
                req_id = msg.get("id")
                if isinstance(req_id, int):
                    with self._resp_lock:
                        q = self._responses.pop(req_id, None)
                    if q is not None:
                        q.put(msg)
        finally:
            self._wake_all_eof()

    def _read_stderr(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        for line in self._proc.stderr:
            stripped = line.strip()
            if stripped:
                self._stderr_tail.append(stripped)

    def _wake_all_eof(self) -> None:
        with self._resp_lock:
            pending = list(self._responses.values())
            self._responses.clear()
        for q in pending:
            try:
                q.put_nowait({"__eof__": True})
            except queue.Full:
                pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        deadline = time.time() + 2.5
        while proc.poll() is None and time.time() < deadline:
            time.sleep(0.05)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        self._wake_all_eof()

    def __enter__(self) -> "StdioMcpClient":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
