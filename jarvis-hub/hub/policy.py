"""Hard-rule engine.

Pure code, no model involved. Every tool call becomes an `Action` and is
evaluated here before anything runs. A match produces a `gate` decision: the
action is parked until the owner approves that exact action with a passkey.

Design notes (learned from red-teaming the first version):
* A deny-list of regexes can't make a free-form shell safe. So `shell_run` is
  SAFE-LISTED: only a single plainly read-only command (or a pipe of them) with
  no shell metacharacters runs without approval. Everything else needs the passkey.
* Paths are resolved with realpath() before any comparison (symlink + '..' safe),
  relative tokens resolve against the command's cwd, and the cwd itself is checked.
* The hub protects itself: its state dir is untouchable, its code/policy/.git
  can't be written. Those rules are built in and cannot be edited from YAML.
"""
from __future__ import annotations

import fnmatch
import glob
import hashlib
import json
import unicodedata
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from .util import norm_key

PATH_KEYS = {"path", "paths", "file", "src", "dst", "dest", "cwd", "dir", "directory"}
MAX_COMMAND = 2000
MAX_REGEX_TEXT = 2000        # longer text is already gated as unsafe; regex on it could stall the server
SHELL_META = set(";&<>`$(){}\n\r*?[]#!") | (set("%^") if os.name == "nt" else {"\\"})

# Programs that only read. Extend in policy.yaml (`shell_safe:`) at your own risk.
DEFAULT_SHELL_SAFE = [
    "ls", "dir", "pwd", "echo", "date", "whoami", "hostname", "uname", "cat", "head", "tail", "wc",
    "grep", "rg", "stat", "file", "which", "where", "nvidia-smi", "sort",
    "get-date", "get-location", "get-childitem", "get-content", "get-process", "get-computerinfo",
    "get-ciminstance", "select-string", "test-path", "write-output", "select-object", "sort-object",
    "format-table", "format-list", "measure-object", "convertto-json", "out-string",
]
GIT_SAFE_SUB = {"status", "log", "diff", "show", "rev-parse", "ls-files", "blame", "describe", "branch"}
GIT_BAD_ARGS = re.compile(r"^(--output|--ext-diff|--textconv|-c$|-C$|--exec-path|-d$|-D$|-m$|-M$|--delete|--move|--copy)", re.I)
# Flags that make an otherwise read-only program run other programs or change the system.
ARG_DENY = {
    "sort": r"^(-o|--output|-T|--temporary-directory|--compress-program|--files0-from|-S|--buffer-size)",
    "rg": r"^(--pre|--pre-glob|--hostname-bin|-z|--search-zip)",
    "file": r"^(-C|--compile|-m|--magic-file)",
    "wc": r"^--files0-from",
    "tail": r"^(-f|-F|--follow|-s|--sleep)",
    "grep": r"^(-f|--file)",
}
ARG_ONLY = {   # every argument must match
    "nvidia-smi": r"^(--query-gpu=[\w.,]+|--format=[\w,]+|-L|--list-gpus|-q|--query|-i|--id=\d+|\d+)$",
    "hostname": r"^(-f|-s|-i|-I|-d|-A|--fqdn|--short|--ip-address)$",
    "date": r"^(\+[^\s]*|-u|--utc|--universal|-I\w*|--iso-8601(=\w+)?|-R|--rfc-email)$",
}
GIT_BRANCH_OK = {"-a", "-r", "-v", "-vv", "--all", "--remotes", "--verbose", "--list", "--show-current"}
DEVICE_PREFIXES = ("/proc/", "/sys/", "/dev/")
VERSION_PROGS = {"python", "python3", "node", "npm", "pip", "git", "ollama"}


@dataclass(frozen=True)
class Action:
    tool: str
    args: dict
    labels: frozenset = frozenset()

    def canonical(self) -> str:
        return json.dumps({"tool": self.tool, "args": self.args}, sort_keys=True, separators=(",", ":"), default=str)

    def digest(self) -> str:
        return hashlib.sha256(self.canonical().encode(errors="surrogatepass")).hexdigest()

    def summary(self) -> str:
        """Full text of what will run, escaped for display. Never truncated: the owner must see
        every byte they approve (the digest covers the same full arguments)."""
        parts = []
        for k, v in self.args.items():
            s = v if isinstance(v, str) else json.dumps(v, default=str)
            parts.append(f"{k}={visible(s)}")
        return f"{self.tool}({', '.join(parts)})"


def visible(s: str) -> str:
    """Escape control, format (zero-width, bidi) and private-use characters so the approval
    text shows exactly what will run, not what a bidi trick makes it look like."""
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Co", "Cs", "Zl", "Zp") and ch not in "\n\t":
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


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
    readonly: bool = False                # allowed AND known to have no side effects
    private: bool = False                 # touched a private path: output must stay local

    @property
    def overridable(self) -> bool:
        return all(r.override != "never" for r in self.rules)


# ----------------------------------------------------------------- shell analysis

@dataclass
class Shell:
    safe: bool
    reason: str = ""
    tokens: list = field(default_factory=list)   # every token after the program names


def _meta_free(s: str) -> bool:
    return not (set(s) & SHELL_META)


def analyze_shell(command, safe_progs: set[str]) -> Shell:
    if not isinstance(command, str) or not command.strip():
        return Shell(False, "empty or non-text command")
    if len(command) > MAX_COMMAND:
        return Shell(False, f"command is {len(command)} chars, too long to review")
    if "||" in command:
        return Shell(False, "uses shell operators")
    segments = command.split("|")
    tokens: list[str] = []
    for seg in segments:
        if not seg.strip():
            return Shell(False, "empty pipe segment", tokens)
        if not _meta_free(seg):
            return Shell(False, "uses shell features (redirects, chaining, variables, globs)", _loose_tokens(command))
        try:
            toks = shlex.split(seg, posix=(os.name != "nt"))
        except ValueError:
            return Shell(False, "cannot be parsed", _loose_tokens(command))
        if not toks:
            return Shell(False, "empty segment", tokens)
        prog = os.path.basename(toks[0].replace("\\", "/")).casefold()
        for ext in (".exe", ".cmd", ".bat", ".ps1"):
            prog = prog.removesuffix(ext)
        args = toks[1:]
        tokens += [t for t in args]
        if any(a.startswith("~") and len(a) > 1 and a[1] not in "/\\" for a in args):
            return Shell(False, "uses ~user expansion", tokens)
        if prog == "git":
            sub = next((a for a in args if not a.startswith("-")), None)
            if args and args[0].startswith("-") and not (len(args) == 1 and args[0] in ("--version", "-v")):
                return Shell(False, "git global options aren't on the safe list", tokens)
            if len(args) == 1 and args[0] in ("--version", "-v"):
                continue
            if sub not in GIT_SAFE_SUB or any(GIT_BAD_ARGS.match(a) for a in args):
                return Shell(False, "git command isn't read-only", tokens)
            if sub == "branch" and any(a not in GIT_BRANCH_OK for a in args[1:]):
                return Shell(False, "git branch with arguments can change branches", tokens)
            continue
        if prog in VERSION_PROGS and len(args) == 1 and args[0] in ("--version", "-v", "-V", "version"):
            continue
        if prog not in safe_progs:
            return Shell(False, f"'{prog}' is not on the read-only safe list", tokens)
        if prog in ARG_DENY and any(re.match(ARG_DENY[prog], a) for a in args):
            return Shell(False, f"'{prog}' option can write files or run programs", tokens)
        if prog in ARG_ONLY and not all(re.match(ARG_ONLY[prog], a) for a in args):
            return Shell(False, f"'{prog}' arguments aren't on the read-only list", tokens)
    return Shell(True, "", tokens)


def _loose_tokens(command: str) -> list[str]:
    return [t for t in re.split(r"[\s;&|<>()`$'\"=,{}]+", command) if t]


# ---------------------------------------------------------------- path helpers

def _glob_match(path: str, pattern: str) -> bool:
    pat = os.path.expanduser(pattern).replace("\\", "/").casefold()
    if not pat.startswith("/") and not re.match(r"^[a-z]:/", pat) and not pat.startswith("**"):
        pat = "**/" + pat
    # fnmatch's '*' already crosses '/', so '**/x' == '*/x'
    return fnmatch.fnmatchcase(path, pat) or fnmatch.fnmatchcase(path, pat.replace("**/", "*/"))


def _under(p: str, roots: list[str]) -> bool:
    return any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)


def _candidates(raw: str, base: str | None) -> list[str]:
    """Normalised forms of a path (and the dir form, so '~/.ssh' matches '**/.ssh/**')."""
    out = []
    forms = [raw]
    if any(c in raw for c in "*?["):
        forms += glob.glob(os.path.expanduser(raw), recursive=False)[:50]
    for f in forms:
        try:
            k = norm_key(f, base)
        except (OSError, ValueError):
            continue
        out += [k, k.rstrip("/") + "/"]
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
    def __init__(self, rules: list[Rule], workspace_roots: list[str], protected_rw: list, protected_w: list,
                 shell_safe: list[str] | None = None, private_paths: list[str] | None = None, source_sha: str = ""):
        self.rules = rules
        self.workspace_roots = [norm_key(r) for r in workspace_roots]
        self.protected_rw = [norm_key(str(p)) for p in protected_rw]
        self.protected_w = [norm_key(str(p)) for p in protected_w]
        self.shell_safe = {s.casefold() for s in (shell_safe if shell_safe is not None else DEFAULT_SHELL_SAFE)}
        self.private_paths = list(private_paths or [])
        self.source_sha = source_sha

    @classmethod
    def load(cls, path: Path, protected_rw: list | None = None, protected_w: list | None = None) -> "Policy":
        raw = Path(path).read_bytes()
        data = yaml.safe_load(raw) or {}
        rules, seen = [], set()
        _validate(data)
        for r in data.get("rules", []):
            if r["id"] in seen:
                raise ValueError(f"duplicate rule id {r['id']}")
            seen.add(r["id"])
            override = r.get("override", "passkey")
            if override not in ("passkey", "never"):
                raise ValueError(f"rule {r['id']}: override must be 'passkey' or 'never'")
            rules.append(Rule(
                id=r["id"], description=r.get("description", r["id"]), override=override,
                tools=tuple(r.get("tools", ["*"])), path_globs=tuple(r.get("path_globs", [])),
                regex=tuple(r.get("regex", [])), labels=frozenset(r.get("labels", [])),
                outside_workspace=bool(r.get("outside_workspace", False))))
        return cls(rules, data.get("workspace_roots", []),
                   [*(protected_rw or [])], [*(protected_w or []), str(Path(path).resolve())],
                   data.get("shell_safe"), data.get("private_paths"), hashlib.sha256(raw).hexdigest())

    # -- evaluation ------------------------------------------------------
    def evaluate(self, action: Action) -> Decision:
        hits: list[Rule] = []
        cwd = action.args.get("cwd") if isinstance(action.args.get("cwd"), str) else None
        shell = analyze_shell(action.args.get("command"), self.shell_safe) if action.tool == "shell_run" else None
        paths = self._paths(action, shell, cwd)
        writes = action.tool == "fs_write" or (shell is not None and not shell.safe)

        # Kernel, process and device files: can leak secrets (/proc/*/environ) or hang the PC.
        if any(p.rstrip("/") + "/" in DEVICE_PREFIXES or p.startswith(DEVICE_PREFIXES)
               or p.rstrip("/") in ("/proc", "/sys", "/dev") for p in paths):
            hits.append(Rule("kernel_and_device_paths", "Reads kernel, process or device files, which can leak "
                             "secrets or block the PC", override="never", builtin=True))

        # Built-in self-protection. Never overridable.
        if any(_under(p, self.protected_rw) for p in paths):
            hits.append(Rule("hub_state_protected", "Touches the hub's own passkeys, devices, keys or audit log",
                             override="never", builtin=True))
        elif writes and any(_under(p, self.protected_w) for p in paths):
            hits.append(Rule("hub_code_protected", "Would modify the hub's own code, policy, models config or .git",
                             override="never", builtin=True))

        extra = [" ".join(shell.tokens)] if shell is not None else []   # regexes also see unquoted words
        for rule in self.rules:
            if self._matches(rule, action, paths, extra):
                hits.append(rule)

        if shell is not None and not shell.safe:
            hits.append(Rule("shell_not_safe", f"Shell command needs approval: {shell.reason}", builtin=True))

        private = any(_glob_match(p, g) for p in paths for g in self.private_paths)
        if hits:
            return Decision("gate", hits, private=private)
        return Decision("allow", readonly=bool(shell and shell.safe), private=private)

    def _paths(self, action: Action, shell: Shell | None, cwd: str | None) -> list[str]:
        out: list[str] = []
        for k, v in action.args.items():
            if k in PATH_KEYS:
                for x in (v if isinstance(v, (list, tuple)) else [v]):
                    if isinstance(x, (str, os.PathLike)):
                        out += _candidates(str(x), None)
        if shell is not None:
            if cwd:
                out += _candidates(cwd, None)                   # the working dir the shell will really use
            base = cwd or (self.workspace_roots[0] if self.workspace_roots else None)
            for t in shell.tokens:
                out += _candidates(t, base)                      # EVERY token, resolved against the workspace/cwd
                if "=" in t:
                    out += _candidates(t.split("=", 1)[1], base)

        return out

    def _matches(self, rule: Rule, action: Action, paths: list[str], extra: list[str] = ()) -> bool:
        if not any(fnmatch.fnmatchcase(action.tool, t) for t in rule.tools):
            return False
        if rule.labels and not (rule.labels & action.labels):
            return False
        if rule.path_globs and not any(_glob_match(p, g) for p in paths for g in rule.path_globs):
            return False
        if rule.regex:
            texts = [t for t in list(_strings(action.args)) + list(extra) if len(t) <= MAX_REGEX_TEXT]
            flags = re.I | re.M | re.S
            if not any(re.search(rx, t, flags) for rx in rule.regex for t in texts):
                return False
        if rule.outside_workspace:
            if not paths:
                return False
            if all(_under(p, self.workspace_roots) for p in paths):
                return False
        return True


_STR_LISTS = ("tools", "path_globs", "regex")


def _validate(data: dict) -> None:
    """Refuse to start on a malformed policy. A typo must never silently weaken a rule."""
    if not isinstance(data, dict):
        raise ValueError("policy.yaml must be a mapping")
    rules = data.get("rules") or []
    if not isinstance(rules, list):
        raise ValueError("'rules' must be a list")
    for ws in ("workspace_roots", "shell_safe", "private_paths"):
        v = data.get(ws)
        if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
            raise ValueError(f"'{ws}' must be a list of strings")
    for i, r in enumerate(rules):
        where = f"rule #{i + 1}"
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not r["id"]:
            raise ValueError(f"{where}: needs a text 'id'")
        where = f"rule {r['id']}"
        for key in _STR_LISTS:
            v = r.get(key, [])
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError(f"{where}: '{key}' must be a list of text values")
        for rx in r.get("regex", []):
            try:
                re.compile(rx)
            except re.error as e:
                raise ValueError(f"{where}: bad regex {rx!r}: {e}") from None
        if "outside_workspace" in r and not isinstance(r["outside_workspace"], bool):
            raise ValueError(f"{where}: 'outside_workspace' must be true or false")
        if "description" in r and not isinstance(r["description"], str):
            raise ValueError(f"{where}: 'description' must be text")
