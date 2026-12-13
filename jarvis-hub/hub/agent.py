"""The assistant loop: route -> model -> tools (through the gate) -> reply.

If a tool call hits a hard rule the loop stops and returns `needs_approval`.
After you approve with your passkey the action runs once, exactly as requested.
(v1: the model is not resumed after an approval; the result goes straight back to you.)
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from .ontology import Ontology
from .providers import Completion, Provider
from .router import Request, Router
from .tools import ToolRunner

MAX_STEPS = 8
SYSTEM = (
    "You are Jarvis, a voice assistant running on the user's PC. Be brief; replies are spoken aloud. "
    "Use tools to act. Some actions need the user's passkey: if a tool says it needs approval, "
    "tell the user briefly and stop. Never try to work around a refusal."
)


@dataclass
class AgentResult:
    status: str                     # done | needs_approval | refused | error
    text: str = ""
    tier: str | None = None
    route: str = ""
    approvals: list = field(default_factory=list)

    def public(self) -> dict:
        return {"status": self.status, "text": self.text, "tier": self.tier, "route": self.route,
                "approvals": [a.public() for a in self.approvals]}


class Agent:
    def __init__(self, router: Router, providers: dict[str, Provider], runner: ToolRunner,
                 ontology: Ontology, audit):
        self.router, self.providers, self.runner, self.ontology, self.audit = router, providers, runner, ontology, audit

    def run(self, text: str, labels=frozenset(), has_image: bool = False) -> AgentResult:
        labels = frozenset(labels)
        available = {t for t, p in self.providers.items() if p.available()}
        route = self.router.plan(Request(text, labels, has_image, est_tokens=len(text) // 4), available)
        self.audit.append("route", task=route.task_type, chain=route.chain, why=route.reason, labels=sorted(labels))
        if route.refused:
            return AgentResult("refused", route.refused, route=route.reason)

        known = set(self.runner.registry.names())
        context = self.ontology.slice_for(text)
        sys_msg = SYSTEM + (f"\nKnown context:\n{context}" if context else "")
        last_err = ""
        for tier in route.chain:
            res, side_effects = self._try_tier(tier, route.task_type, sys_msg, text, labels, known)
            if res is not None:
                res.route = route.reason
                return res
            last_err = f"{tier} failed"
            if side_effects:      # never replay actions that already changed something on another model
                return AgentResult("error", "A model failed after some actions had already run, so I stopped "
                                   "instead of repeating them. Check what changed and tell me what to do next.",
                                   route=route.reason)
        return AgentResult("error", f"All models failed ({last_err}).", route=route.reason)

    def _try_tier(self, tier, task, sys_msg, text, labels, known) -> tuple[AgentResult | None, bool]:
        provider = self.providers[tier]
        messages = [{"role": "system", "content": sys_msg}, {"role": "user", "content": text}]
        tools = self.runner.registry.schemas()
        t0, approvals, side_effects = time.time(), [], False
        for _ in range(MAX_STEPS):
            try:
                comp: Completion = provider.complete(messages, tools)
            except Exception as e:                                # a broken provider must not 500 the API
                comp = Completion(ok=False, error=f"{type(e).__name__}: {e}")
            bad = (not comp.ok) or any(c.name not in known or not isinstance(c.args, dict) for c in comp.tool_calls)
            if bad:
                self.router.stats.record(task, tier, False, int((time.time() - t0) * 1000))
                self.audit.append("model_failed", tier=tier, error=comp.error or "invalid tool call")
                return None, side_effects   # escalate to the next tier
            if not comp.tool_calls:
                self.router.stats.record(task, tier, True, int((time.time() - t0) * 1000))
                status = "needs_approval" if approvals else "done"
                return AgentResult(status, comp.text, tier, approvals=approvals), side_effects

            messages.append({"role": "assistant", "content": comp.text or None, "tool_calls": [
                {"id": c.id, "type": "function", "function": {"name": c.name, "arguments": json.dumps(c.args)}}
                for c in comp.tool_calls]})
            for c in comp.tool_calls:
                r = self.runner.call(c.name, c.args, labels=labels, source=f"agent:{tier}")
                side_effects = side_effects or r.side_effects
                if r.status == "ok" and r.private and tier != "local":
                    # private data must not be fed to a cloud model, so stop here
                    self.audit.append("private_output_withheld", tier=tier, tool=c.name)
                    return AgentResult("refused", "That touched private data, so I won't pass it to a cloud model. "
                                       "Ask again with the local model available.", tier, approvals=approvals), side_effects
                if r.status == "needs_approval":
                    approvals.append(r.pending)
                    content = "Needs the user's passkey approval. Do not retry."
                elif r.status == "denied":
                    content = f"Refused: {r.output}. Do not retry."
                else:
                    content = json.dumps(r.output, default=str) if r.status == "ok" else f"error: {r.output}"
                messages.append({"role": "tool", "tool_call_id": c.id, "content": content})
        self.router.stats.record(task, tier, False)
        return None, side_effects
