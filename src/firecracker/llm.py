"""Ollama (local default) and OpenRouter LLM client with native tools + strict JSON action fallback."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Literal, Optional

import httpx
from pydantic import BaseModel, Field, ValidationError

from firecracker.config import LlmConfig


class LlmError(RuntimeError):
    """Raised when the LLM endpoint fails or returns unusable output."""


class AgentAction(BaseModel):
    thought: str = Field(default="", description="Concise reasoning explaining the chosen next step.")
    action: Literal[
        "navigate",
        "click",
        "hover",
        "go_back",
        "screenshot",
        "record_finding",
        "finish",
    ]
    url: Optional[str] = None
    target: Optional[str] = None
    description: Optional[str] = None
    # Finding fields
    title: Optional[str] = None
    severity: Optional[Literal["critical", "high", "medium", "low", "info"]] = None
    confidence: Optional[Literal["certain", "firm", "tentative"]] = None
    category: Optional[str] = None
    cwe: Optional[str] = None
    impact: Optional[str] = None
    remediation: Optional[str] = None
    reproduction_steps: Optional[list[str]] = None
    summary: Optional[str] = None


AGENT_TOOL_SCHEMA = {
    "type": "function",
    "function": {
        "name": "take_action",
        "description": "Select the single next authorized web security testing action.",
        "parameters": AgentAction.model_json_schema(),
    },
}


@dataclass
class OllamaModelInfo:
    name: str
    capabilities: list[str]
    context_length: Optional[int] = None


def list_ollama_models(base_url: str, timeout: float = 5.0) -> list[OllamaModelInfo]:
    url = base_url.rstrip("/") + "/api/tags"
    resp = httpx.get(url, timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    out: list[OllamaModelInfo] = []
    for m in data.get("models", []) or []:
        if not isinstance(m, dict):
            continue
        name = str(m.get("name") or m.get("model") or "")
        caps = [str(c) for c in (m.get("capabilities") or [])]
        ctx = None
        details = m.get("details")
        if isinstance(details, dict) and details.get("context_length"):
            ctx = int(details["context_length"])
        if name:
            out.append(OllamaModelInfo(name=name, capabilities=caps, context_length=ctx))
    return out


class LlmClient:
    """Unified reasoning client for local Ollama and OpenRouter OpenAI-compatible APIs."""

    def __init__(self, config: LlmConfig) -> None:
        self.config = config
        self.model: str = config.model or ""
        self.supports_native_tools: bool = False
        self._resolved = False

    def resolve(self) -> None:
        if self._resolved:
            return
        if self.config.provider == "ollama":
            models = list_ollama_models(self.config.base_url, timeout=10.0)
            if not models:
                raise LlmError(
                    f"No Ollama models installed at {self.config.base_url}. Run `ollama pull <model>` first."
                )
            chosen: Optional[OllamaModelInfo] = None
            if self.config.model:
                for m in models:
                    if m.name == self.config.model or m.name.startswith(self.config.model + ":"):
                        chosen = m
                        break
                if chosen is None:
                    avail = ", ".join(m.name for m in models)
                    raise LlmError(
                        f"Configured Ollama model '{self.config.model}' not found. Available: {avail}"
                    )
            else:
                chosen = models[0]
            self.model = chosen.name
            if self.config.tool_mode == "tools":
                self.supports_native_tools = True
            elif self.config.tool_mode == "json":
                self.supports_native_tools = False
            else:
                self.supports_native_tools = "tools" in chosen.capabilities
        else:
            api_key = os.environ.get(self.config.api_key_env, "")
            if not api_key:
                raise LlmError(
                    f"OpenRouter API key missing in environment variable {self.config.api_key_env}."
                )
            if not self.config.model:
                raise LlmError("llm.model must be set when using provider: openrouter.")
            self.model = self.config.model
            self.supports_native_tools = self.config.tool_mode in ("auto", "tools")
        self._resolved = True

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        json_mode: bool = False,
        tools: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        self.resolve()
        if self.config.provider == "ollama":
            return self._chat_ollama(messages, json_mode=json_mode, tools=tools)
        return self._chat_openrouter(messages, json_mode=json_mode, tools=tools)

    def _chat_ollama(
        self,
        messages: list[dict[str, Any]],
        *,
        json_mode: bool,
        tools: Optional[list[dict[str, Any]]],
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": self.config.temperature},
        }
        if tools and self.supports_native_tools:
            payload["tools"] = tools
        elif json_mode:
            payload["format"] = "json"
        url = self.config.base_url.rstrip("/") + "/api/chat"
        try:
            resp = httpx.post(url, json=payload, timeout=self.config.timeout_seconds)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as exc:
            raise LlmError(f"Ollama request failed ({url}): {exc}") from exc
        msg = data.get("message") or {}
        return {
            "content": str(msg.get("content") or ""),
            "tool_calls": msg.get("tool_calls") or [],
            "raw": data,
        }

    def _chat_openrouter(
        self,
        messages: list[dict[str, Any]],
        *,
        json_mode: bool,
        tools: Optional[list[dict[str, Any]]],
    ) -> dict[str, Any]:
        api_key = os.environ.get(self.config.api_key_env, "")
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.config.temperature,
        }
        if tools and self.supports_native_tools:
            payload["tools"] = tools
        elif json_mode:
            payload["response_format"] = {"type": "json_object"}
        url = self.config.base_url.rstrip("/") + "/chat/completions"
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        try:
            resp = httpx.post(url, json=payload, headers=headers, timeout=self.config.timeout_seconds)
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPError as exc:
            raise LlmError(f"OpenRouter request failed ({url}): {exc}") from exc
        choices = data.get("choices") or []
        msg = choices[0].get("message", {}) if choices else {}
        return {
            "content": str(msg.get("content") or ""),
            "tool_calls": msg.get("tool_calls") or [],
            "raw": data,
        }

    def decide_action(self, system_prompt: str, state_prompt: str) -> tuple[AgentAction, str]:
        """Requests one structured AgentAction with retry/repair for smaller local models."""
        self.resolve()
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": state_prompt},
        ]
        use_tools = self.supports_native_tools
        res = self.chat(
            messages,
            json_mode=not use_tools,
            tools=[AGENT_TOOL_SCHEMA] if use_tools else None,
        )
        raw_text = res["content"]
        # Check native tool calls first
        tool_calls = res.get("tool_calls") or []
        if tool_calls:
            fn = tool_calls[0].get("function") or {}
            args = fn.get("arguments")
            if isinstance(args, str):
                raw_text = args
            elif isinstance(args, dict):
                return AgentAction.model_validate(args), json.dumps(args)

        parsed = extract_json_object(raw_text)
        if parsed is not None:
            try:
                return AgentAction.model_validate(parsed), raw_text
            except ValidationError:
                pass

        # One repair turn for smaller completion-only models (e.g. 8B local models)
        repair_messages = [
            {"role": "system", "content": "Return ONLY a single valid JSON object matching the action schema."},
            {
                "role": "user",
                "content": (
                    f"Previous output was invalid:\n{raw_text[:1200]}\n\n"
                    "Convert it into a single valid JSON object with required key `action` "
                    "(one of: navigate, click, hover, go_back, screenshot, record_finding, finish) and `thought`."
                ),
            },
        ]
        res2 = self.chat(repair_messages, json_mode=True)
        raw2 = res2["content"]
        parsed2 = extract_json_object(raw2)
        if parsed2 is None:
            raise LlmError(f"Could not parse JSON action from LLM output: {raw2[:400]}")
        try:
            return AgentAction.model_validate(parsed2), raw2
        except ValidationError as exc:
            raise LlmError(f"LLM action failed schema validation: {exc}") from exc

    def draft_prose(self, system_prompt: str, user_prompt: str) -> str:
        """Generates human-sounding report narrative grounded strictly in supplied evidence."""
        res = self.chat(
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            json_mode=False,
        )
        return res["content"].strip()


def extract_json_object(text: str) -> Optional[dict[str, Any]]:
    if not text:
        return None
    s = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", s, re.DOTALL)
    candidates = [fence.group(1)] if fence else []
    candidates.append(s)
    start = s.find("{")
    end = s.rfind("}")
    if start >= 0 and end > start:
        candidates.append(s[start : end + 1])
    for cand in candidates:
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    return None
