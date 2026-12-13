"""Hard-rule engine.

Pure code, no model involved. Every tool call is turned into an `Action` and
evaluated here before anything runs. A match produces a `gate` decision: the
action is parked until the owner approves that exact action with a passkey.

Rules loaded from policy.yaml can be overridden by the owner (override:
passkey) or made absolute (override: never). A small set of built-in rules that
protect the hub itself is always `never` and cannot be edited from YAML.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

PATH_KEYS = {"path", "paths", "file", "src", "dst", "dest", "cwd", "dir", "directory"}
TOKEN_PATH_HINT = re.compile(r"[\\/]|^~|^\.")


@dataclass(frozen=True)
class Action:
    tool: str
    args: dict
    labels: frozenset = frozenset()

    def canonical(self) -> str:
        return json.dumps(
            {"tool": self.tool, "args": self.args},
            sort_keys=True, separators=(",", ":"), default=str,
        )

    def digest(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()

    def summary(self, limit: int = 160) -> str:
        parts = []
        for k, v in self.args.items():
            s = v if isinstance(v, str) else json.dumps(v, default=str)
            if len(s) > limit:
                s = s[:limit] + f"... ({len(s)} chars)"
            parts.append(f"{k}={s}")
        return f"{self.tool}({', '.join(parts)})"


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    override: str = "passkey"            # "passkey" | "never"
    tools: tuple = ("*",)
    path_globs: tuple = ()
    regex: tuple = ()
    labels: frozenset = frozenset()
    outside_workspace: bool = False
    builtin: bool = False

    def to_public(self) -> dict:
        return {"id": self.id, "description": self.description, "override": self.override}


@dataclass
class Decision:
    verdict: str                          # "allow" | "gate"
    rules: list = field(default_factory=list)

    @property
    def overridable(self) -> bool:
        return all(r.override != "never" for r in self.rules)


# ---------------------------------------------------------------- path helpers

def _norm(p: str) -> str:
    """Absolute, user/env-expanded, symlink-resolved, forward-slash, casefolded."""
    p = os.path.expandvars(os.path.expanduser(p.strip().strip("\"'")))
    p = os.path.abspath(p)
    try:
        p = os.path.realpath(p)
    except OSError:
        pass
    return p.replace("\\", "/").casefold()


def _glob_match(path: str, pattern: str) -> bool:
    pat = os.path.expanduser(pattern).replace("\\", "/").casefold()
    if not pat.startswith("/") and not re.match(r"^[a-z]:/", pat) and not pat.startswith("**"):
        pat = "**/" + pat
    # fnmatch's '*' already crosses '/', so '**/x' == '*/x'
    return fnmatch.fnmatchcase(path, pat) or fnmatch.fnmatchcase(path, pat.replace("**/", "*/"))


def extract_paths(action: Action) -> list[str]:
    out: list[str] = []
    for k, v in action.args.items():
        if k in PATH_KEYS:
            vals = v if isinstance(v, (list, tuple)) else [v]
            out += [_norm(str(x)) for x in vals if isinstance(x, (str, os.PathLike))]
    cmd = action.args.get("command")
    if isinstance(cmd, str):
        try:
            tokens = shlex.split(cmd, posix=(os.name != "nt"))
        except ValueError:
            tokens = cmd.split()
        for t in tokens:
            t = t.strip("\"'")
            if t and TOKEN_PATH_HINT.search(t):
                out.append(_norm(t))
    return out


def _strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


# ------------------------------------------------------------------- the engine

class Policy:
    def __init__(self, rules: list[Rule], workspace_roots: list[str], protected: list[str], source_sha: str = ""):
        self.rules = rules
        self.workspace_roots = [_norm(r) for r in workspace_roots]
        self.protected = [_norm(p) for p in protected]
        self.source_sha = source_sha

    # -- loading ---------------------------------------------------------
    @classmethod
    def load(cls, path: Path, protected_paths: list[Path] | None = None) -> "Policy":
        raw = Path(path).read_bytes()
        data = yaml.safe_load(raw) or {}
        rules = []
        seen = set()
        for r in data.get("rules", []):
            if r["id"] in seen:
                raise ValueError(f"duplicate rule id {r['id']}")
            seen.add(r["id"])
            override = r.get("override", "passkey")
            if override not in ("passkey", "never"):
                raise ValueError(f"rule {r['id']}: override must be 'passkey' or 'never'")
            rules.append(Rule(
                id=r["id"], description=r.get("description", r["id"]), override=override,
                tools=tuple(r.get("tools", ["*"])),
                path_globs=tuple(r.get("path_globs", [])),
                regex=tuple(r.get("regex", [])),
                labels=frozenset(r.get("labels", [])),
                outside_workspace=bool(r.get("outside_workspace", False)),
            ))
        prot = [str(p) for p in (protected_paths or [])] + [str(Path(path).resolve())]
        return cls(rules, data.get("workspace_roots", []), prot, hashlib.sha256(raw).hexdigest())

    # -- evaluation ------------------------------------------------------
    def evaluate(self, action: Action) -> Decision:
        hits: list[Rule] = []
        paths = extract_paths(action)

        # Built-in self-protection: the hub's own policy, keys and logs. Never overridable.
        for p in paths:
            if any(p == pr or p.startswith(pr.rstrip("/") + "/") for pr in self.protected):
                hits.append(Rule("hub_self_protection",
                                 "Touches the hub's own policy, passkeys, devices or audit log",
                                 override="never", builtin=True))
                break

        for rule in self.rules:
            if self._matches(rule, action, paths):
                hits.append(rule)

        return Decision("gate", hits) if hits else Decision("allow")

    def _matches(self, rule: Rule, action: Action, paths: list[str]) -> bool:
        if not any(fnmatch.fnmatchcase(action.tool, t) for t in rule.tools):
            return False
        if rule.labels and not (rule.labels & action.labels):
            return False
        if rule.path_globs and not any(_glob_match(p, g) for p in paths for g in rule.path_globs):
            return False
        if rule.regex:
            texts = list(_strings(action.args))
            if not any(re.search(rx, t, re.I | re.M) for rx in rule.regex for t in texts):
                return False
        if rule.outside_workspace:
            targets = [p for p in paths] or []
            if not targets:
                return False
            if all(any(p == r or p.startswith(r.rstrip("/") + "/") for r in self.workspace_roots) for p in targets):
                return False
        return True
