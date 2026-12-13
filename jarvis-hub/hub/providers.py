"""Model providers behind one interface.

`LiteLLMProvider` talks to Ollama / Gemini / Claude through LiteLLM (install it
and set the model strings in models.yaml). `ScriptedProvider` is for tests and
for running the hub with no models configured.
"""
from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


@dataclass
class Completion:
    text: str = ""
    tool_calls: list = field(default_factory=list)
    ok: bool = True
    error: str | None = None


class Provider(Protocol):
    tier: str

    def available(self) -> bool: ...
    def complete(self, messages: list, tools: list) -> Completion: ...


class LiteLLMProvider:
    ENV_KEY = {"gemini": "GEMINI_API_KEY", "claude": "ANTHROPIC_API_KEY"}

    def __init__(self, tier: str, model: str, api_base: str | None = None):
        self.tier, self.model, self.api_base = tier, model, api_base

    def available(self) -> bool:
        try:
            import litellm  # noqa: F401
        except ImportError:
            return False
        if self.tier == "local":
            try:
                base = self.api_base or "http://localhost:11434"
                urllib.request.urlopen(base + "/api/tags", timeout=0.5).close()
                return True
            except Exception:
                return False
        return bool(os.environ.get(self.ENV_KEY.get(self.tier, "")))

    def complete(self, messages: list, tools: list) -> Completion:
        try:
            import litellm
            resp = litellm.completion(model=self.model, messages=messages, tools=tools or None,
                                      api_base=self.api_base, timeout=60)
            msg = resp.choices[0].message
            calls = []
            for tc in (getattr(msg, "tool_calls", None) or []):
                raw = tc.function.arguments
                calls.append(ToolCall(tc.id, tc.function.name, json.loads(raw) if isinstance(raw, str) and raw else (raw or {})))
            return Completion(text=msg.content or "", tool_calls=calls)
        except Exception as e:
            return Completion(ok=False, error=f"{type(e).__name__}: {e}")


class ScriptedProvider:
    """Replays prepared completions. `up=False` simulates a tier being down."""

    def __init__(self, tier: str, script: list[Completion], up: bool = True):
        self.tier, self.script, self.up, self.calls = tier, list(script), up, 0

    def available(self) -> bool:
        return self.up

    def complete(self, messages: list, tools: list) -> Completion:
        self.calls += 1
        return self.script.pop(0) if self.script else Completion(text="(no script left)")


def load_providers(path) -> dict:
    """models.yaml: tier -> {model, api_base?}. Missing file => no providers."""
    import yaml
    from pathlib import Path
    p = Path(path)
    if not p.exists():
        return {}
    cfg = yaml.safe_load(p.read_text()) or {}
    return {tier: LiteLLMProvider(tier, c["model"], c.get("api_base")) for tier, c in cfg.get("tiers", {}).items()}
