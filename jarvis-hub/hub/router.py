"""Automatic model selection.

Order of decisions (cheap and deterministic first):
  1. Data labels pin where a request may go. `private` => local models ONLY.
     If no local model is up, the request is refused, never sent to the cloud.
  2. Features pick a starting tier: images / huge context => gemini,
     short single-step commands => local, everything else => claude.
  3. The chain escalates upward on failure: local -> gemini -> claude.
  4. A tier that keeps failing a task type is skipped for it (learned from the
     routing log in stats.json).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

TIERS = ["local", "gemini", "claude"]
PUBLIC_LABELS = {"", "public", "general", "none"}    # anything else is treated as private (fail closed)

COMPLEX_CUES = re.compile(
    r"\b(then|after that|and then|plan|research|analy[sz]e|compare|write|draft|summari[sz]e|"
    r"figure out|investigate|schedule|organi[sz]e|why|explain|should|how|best|fix|translate)\b", re.I)
LONG_CUES = re.compile(r"\b(pdf|document|transcript|spreadsheet|entire (?:file|folder|repo|codebase|document))\b", re.I)
CJK = re.compile(r"[\u3040-\u30ff\u3400-\u9fff\uac00-\ud7af]")   # each CJK character counts as one word


@dataclass
class Request:
    text: str
    labels: frozenset = frozenset()
    has_image: bool = False
    est_tokens: int = 0


@dataclass
class Route:
    chain: list = field(default_factory=list)      # ordered tiers to try
    task_type: str = "simple"
    reason: str = ""
    refused: str | None = None


def classify(req: Request) -> str:
    if req.has_image:
        return "vision"
    if req.est_tokens > 50_000 or LONG_CUES.search(req.text):
        return "long_context"
    words = len(CJK.findall(req.text)) + len(CJK.sub(" ", req.text).split())
    if words <= 14 and not COMPLEX_CUES.search(req.text):
        return "simple"
    return "complex"


START = {"vision": "gemini", "long_context": "gemini", "simple": "local", "complex": "claude"}


class Stats:
    """Per (task_type, tier) success counts, persisted. Used to demote unreliable tiers."""

    MIN_SAMPLES, MIN_RATE = 10, 0.6

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.data: dict = {}
        if self.path and self.path.exists():
            try:
                self.data = json.loads(self.path.read_text())
            except (ValueError, OSError):
                self.data = {}

    def record(self, task_type: str, tier: str, ok: bool, ms: int = 0) -> None:
        d = self.data.setdefault(f"{task_type}:{tier}", {"ok": 0, "fail": 0, "ms": 0})
        d["ok" if ok else "fail"] += 1
        d["ms"] += ms
        if d["ok"] + d["fail"] > 40:             # decay: old failures stop counting, so a tier can recover
            d["ok"] //= 2
            d["fail"] //= 2
        if self.path:
            from .util import atomic_write
            atomic_write(self.path, json.dumps(self.data), mode=0o600, fsync=False)

    def demoted(self, task_type: str, tier: str) -> bool:
        d = self.data.get(f"{task_type}:{tier}")
        if not d:
            return False
        n = d["ok"] + d["fail"]
        return n >= self.MIN_SAMPLES and d["ok"] / n < self.MIN_RATE


class Router:
    def __init__(self, stats: Stats | None = None):
        self.stats = stats or Stats()

    def plan(self, req: Request, available: set[str]) -> Route:
        task = classify(req)
        labels = {str(l).strip().casefold() for l in req.labels}
        private = bool(labels - PUBLIC_LABELS)
        allowed = ["local"] if private else list(TIERS)

        start = START[task]
        if start not in allowed:
            start = allowed[0]
        ordered = TIERS[TIERS.index(start):]
        chain = [t for t in ordered
                 if t in allowed and t in available and not self.stats.demoted(task, t)]
        # Last resort after escalating: any lower tier still allowed (never for private data).
        chain += [t for t in reversed(TIERS[:TIERS.index(start)])
                  if t in allowed and t in available and t not in chain and not self.stats.demoted(task, t)]

        if not chain and not private:      # start tier is down: a lower one beats refusing
            lower = [t for t in reversed(TIERS[:TIERS.index(start)]) if t in allowed and t in available]
            if lower:
                return Route(lower, task, f"{task}: {start} unavailable, falling back to {lower[0]}")
        if not chain:
            if private:
                return Route([], task, "private data stays on local models", refused=
                             "This request is marked private and no local model is available. "
                             "I won't send it to a cloud model.")
            return Route([], task, "no model available", refused="No model is currently available.")

        why = f"{task} -> start {chain[0]}"
        if private:
            why += " (private: local only)"
        return Route(chain, task, why)
