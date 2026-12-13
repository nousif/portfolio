"""Append-only, hash-chained audit log. Editing or deleting a line breaks the chain."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

SENSITIVE_KEYS = ("secret", "pin", "password", "passwd", "token", "key", "pattern", "assertion")
MAX_STR = 200


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[redacted]" if any(s in k.lower() for s in SENSITIVE_KEYS) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    if isinstance(obj, str) and len(obj) > MAX_STR:
        return f"{obj[:MAX_STR]}...[{len(obj)} chars, sha256 {hashlib.sha256(obj.encode()).hexdigest()[:12]}]"
    return obj


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists():
            return "0" * 64
        last = "0" * 64
        for line in self.path.read_text().splitlines():
            if line.strip():
                last = json.loads(line)["hash"]
        return last

    @staticmethod
    def _digest(rec: dict) -> str:
        return hashlib.sha256(json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()

    def append(self, event: str, **fields) -> dict:
        with self._lock:
            rec = {"ts": round(time.time(), 3), "event": event, **redact(fields), "prev": self._last}
            h = self._digest(rec)
            with self.path.open("a") as f:
                f.write(json.dumps({"rec": rec, "hash": h}) + "\n")
            self._last = h
            return rec

    def verify(self) -> tuple[bool, int]:
        """Return (intact, lines_checked)."""
        prev, n = "0" * 64, 0
        if not self.path.exists():
            return True, 0
        for line in self.path.read_text().splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj["rec"].get("prev") != prev or self._digest(obj["rec"]) != obj["hash"]:
                return False, n
            prev, n = obj["hash"], n + 1
        return True, n

    def tail(self, n: int = 50) -> list[dict]:
        if not self.path.exists():
            return []
        lines = [l for l in self.path.read_text().splitlines() if l.strip()]
        return [json.loads(l)["rec"] for l in lines[-n:]]
