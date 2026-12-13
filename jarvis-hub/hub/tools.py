"""Tool registry and the gate-wrapped runner.

`ToolRunner.call` is the only way a model (or the API) reaches a tool, so the
policy check cannot be skipped by any provider. Add your own tools with
`registry.register(...)`; MCP / Home Assistant tools plug in the same way.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .approvals import ApprovalBroker, ApprovalError, Pending
from .audit import AuditLog
from .policy import Action, Policy
from .util import resolve_path

MAX_OUT = 8000
MAX_ARGS_JSON = 200_000


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict           # JSON schema
    fn: Callable[..., object]
    readonly: bool = False     # True: never changes anything (safe to repeat / escalate)

    def schema(self) -> dict:
        return {"type": "function", "function": {
            "name": self.name, "description": self.description, "parameters": self.parameters}}


class Registry:
    def __init__(self):
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def schemas(self) -> list[dict]:
        return [t.schema() for t in self._tools.values()]

    def names(self) -> list[str]:
        return list(self._tools)


@dataclass
class ToolResult:
    status: str                # ok | needs_approval | denied | error
    output: object = None
    pending: Pending | None = None
    rules: list | None = None
    private: bool = False      # output came from a private path: keep it on local models
    side_effects: bool = False # a state-changing tool actually ran

    def public(self) -> dict:
        d = {"status": self.status}
        if self.status == "ok":
            d["output"] = self.output
        elif self.status == "needs_approval" and self.pending:
            info = self.pending.public()
            info.pop("status", None)            # keep our own status: "needs_approval"
            d.update(info)
        elif self.status == "denied":
            d["error"] = self.output
            d["rules"] = [r.to_public() for r in (self.rules or [])]
        else:
            d["error"] = self.output
        return d


class ToolRunner:
    def __init__(self, registry: Registry, policy: Policy, broker: ApprovalBroker, audit: AuditLog):
        self.registry, self.policy, self.broker, self.audit = registry, policy, broker, audit
        self.default_cwd: str | None = None

    def call(self, name: str, args: dict, *, labels=frozenset(), source: str = "api") -> ToolResult:
        tool = self.registry.get(name) if isinstance(name, str) else None
        if tool and name == "shell_run" and isinstance(args, dict) and not args.get("cwd") and self.default_cwd:
            args = {**args, "cwd": self.default_cwd}          # the policy checks exactly where the shell runs
        if not tool or not isinstance(args, dict):
            self.audit.append("tool_rejected", tool=str(name)[:60], reason="unknown tool or bad args", source=source)
            return ToolResult("error", "unknown tool or bad arguments")
        try:                                   # private deep copy: later mutation by the caller can't change what runs
            raw = json.dumps(args)
            if len(raw) > MAX_ARGS_JSON:
                return ToolResult("error", "arguments too large")
            args = json.loads(raw)
        except (TypeError, ValueError):
            return ToolResult("error", "arguments must be plain JSON")
        action = Action(name, args, frozenset(labels))
        decision = self.policy.evaluate(action)

        if decision.verdict == "allow":
            self.audit.append("tool_allowed", tool=name, args=args, source=source)
            res = self._execute(tool, action, approved_by=None)
            res.private = decision.private
            res.side_effects = res.status == "ok" and not (tool.readonly or decision.readonly)
            return res

        rule_ids = [r.id for r in decision.rules]
        if not decision.overridable:
            self.audit.append("tool_refused", tool=name, args=args, rules=rule_ids, source=source)
            return ToolResult("denied", "blocked by a rule that cannot be overridden", rules=decision.rules)

        try:
            pending = self.broker.create(action, decision)
        except ApprovalError as e:
            self.audit.append("tool_refused", tool=name, reason=str(e), source=source)
            return ToolResult("error", f"{e}. Approve or deny the open requests first.")
        self.audit.append("challenge_created", challenge=pending.id, tool=name, args=args,
                          rules=rule_ids, digest=action.digest(), source=source)
        return ToolResult("needs_approval", pending=pending, rules=decision.rules)

    def run_approved(self, pending: Pending) -> ToolResult:
        action = self.broker.take(pending)              # raises if the stored action was altered
        tool = self.registry.get(action.tool)
        self.audit.append("challenge_approved", challenge=pending.id, method=pending.method,
                          tool=action.tool, digest=action.digest())
        res = self._execute(tool, action, approved_by=pending.method)
        res.side_effects = res.status == "ok" and not tool.readonly
        return res

    def _execute(self, tool: Tool, action: Action, approved_by: str | None) -> ToolResult:
        t0 = time.time()
        try:
            out = tool.fn(**action.args)
            self.audit.append("tool_ok", tool=action.tool, ms=int((time.time() - t0) * 1000), approved_by=approved_by)
            return ToolResult("ok", out)
        except Exception as e:  # tool errors go back to the model, never crash the hub
            self.audit.append("tool_error", tool=action.tool, error=f"{type(e).__name__}: {e}", approved_by=approved_by)
            return ToolResult("error", f"{type(e).__name__}: {e}")


# ------------------------------------------------------------ built-in tools
# They open exactly the path the policy engine resolved (util.resolve_path).

def _clip(s: str) -> str:
    return s if len(s) <= MAX_OUT else s[:MAX_OUT] + f"\n...[truncated, {len(s)} chars]"


MAX_READ = 2_000_000


def _fs_read(path: str) -> str:
    p = resolve_path(path)
    if not os.path.isfile(p):                       # no devices, pipes or directories
        raise ValueError("not a regular file")
    if os.path.getsize(p) > MAX_READ:
        raise ValueError(f"file is over {MAX_READ // 1_000_000} MB")
    return _clip(Path(p).read_text(errors="replace"))


def _fs_list(path: str = ".") -> list[str]:
    return sorted(p.name + ("/" if p.is_dir() else "") for p in Path(resolve_path(path)).iterdir())[:500]


def _fs_write(path: str, content: str) -> str:
    p = Path(resolve_path(path))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return f"wrote {len(content)} chars to {p}"


def _shell_run(command: str, cwd: str | None = None) -> dict:
    if not cwd:
        raise ValueError("shell_run needs a working folder")
    argv = ["powershell", "-NoProfile", "-Command", command] if os.name == "nt" else ["bash", "-c", command]
    r = subprocess.run(argv, capture_output=True, text=True, timeout=15,
                       cwd=resolve_path(cwd) if cwd else None)
    return {"exit": r.returncode, "stdout": _clip(r.stdout), "stderr": _clip(r.stderr)}


def _http_post(url: str, body: str = "") -> dict:
    req = urllib.request.Request(url, data=body.encode(), method="POST")
    with urllib.request.urlopen(req, timeout=20) as r:
        return {"status": r.status, "body": _clip(r.read().decode(errors="replace"))}


def _get_time() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S %Z")


def default_registry() -> Registry:
    obj = lambda props, req=(): {"type": "object", "properties": props, "required": list(req)}
    s = {"type": "string"}
    reg = Registry()
    reg.register(Tool("get_time", "Current local date and time.", obj({}), _get_time, readonly=True))
    reg.register(Tool("fs_list", "List a directory.", obj({"path": s}), _fs_list, readonly=True))
    reg.register(Tool("fs_read", "Read a text file.", obj({"path": s}, ["path"]), _fs_read, readonly=True))
    reg.register(Tool("fs_write", "Write a text file.", obj({"path": s, "content": s}, ["path", "content"]), _fs_write))
    reg.register(Tool("shell_run", "Run a shell command on the PC (PowerShell on Windows). "
                      "Plain read-only commands run directly; anything else needs the owner's approval.",
                      obj({"command": s, "cwd": s}, ["command"]), _shell_run))
    reg.register(Tool("http_post", "POST data to a URL.", obj({"url": s, "body": s}, ["url"]), _http_post))
    return reg
