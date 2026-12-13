"""Append-only, keyed hash-chained audit log.

Each line is HMAC'd over the previous line's hash, so editing, deleting or
reordering lines breaks verification, and a separate head file catches silent
truncation of the tail. This is tamper-EVIDENT, not tamper-proof: someone who can
write the whole state dir can rebuild it. The hub's state dir is therefore
off-limits to every tool, and the head hash is shown in /api/status so you can
note it somewhere else.

Secrets never go in: values are scrubbed by pattern, and file/body contents are
logged only as a length and short hash.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

from .util import atomic_write

SENSITIVE_KEYS = ("secret", "pin", "password", "passwd", "token", "apikey", "api_key", "pattern", "assertion", "authorization")
CONTENT_KEYS = ("content", "body", "data", "text")
MAX_STR = 200
SCRUBS = [
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"\b(sk|pk|rk)-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{6,}"),
    re.compile(r"\bAKIA[0-9A-Z]{8,}"),
    re.compile(r"(?i)\b(api[_-]?key|token|secret|passw(or)?d|pwd|auth)\s*[=:]\s*\S+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
GENESIS = "0" * 64


def scrub(s: str) -> str:
    for rx in SCRUBS:
        s = rx.sub("[redacted]", s)
    return s


def redact(obj, key: str = ""):
    k = key.lower()
    if isinstance(obj, dict):
        return {kk: redact(v, kk) for kk, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v, key) for v in obj]
    if isinstance(obj, str):
        if any(s in k for s in SENSITIVE_KEYS):
            return "[redacted]"
        if k in CONTENT_KEYS and len(obj) > 40:
            return f"[{len(obj)} chars, sha256 {hashlib.sha256(obj.encode(errors='surrogatepass')).hexdigest()[:12]}]"
        obj = scrub(obj)
        if len(obj) > MAX_STR:
            return f"{obj[:MAX_STR]}...[{len(obj)} chars, sha256 {hashlib.sha256(obj.encode(errors='surrogatepass')).hexdigest()[:12]}]"
    return obj


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self.key_path = self.path.with_suffix(".key")
        self.head_path = self.path.with_suffix(".head")
        self._lock = threading.Lock()
        if not self.key_path.exists():
            atomic_write(self.key_path, secrets.token_hex(32))
        self._key = bytes.fromhex(self.key_path.read_text().strip())
        self._last, self._n = self._tail()

    def _tail(self) -> tuple[str, int]:
        last, n = GENESIS, 0
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    try:
                        last, n = json.loads(line)["hash"], n + 1
                    except (json.JSONDecodeError, KeyError):
                        break
        return last, n

    def _mac(self, rec: dict) -> str:
        body = json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str).encode()
        return hmac.new(self._key, body, hashlib.sha256).hexdigest()

    def _last_line_hash(self) -> tuple[str, int] | None:
        """Read the tail of the file (another process may have appended since we last looked)."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return (GENESIS, 0)
        with self.path.open("rb") as f:
            f.seek(max(0, self.path.stat().st_size - 65536))
            lines = [l for l in f.read().splitlines() if l.strip()]
        try:
            return (json.loads(lines[-1])["hash"], None)  # count unknown; refreshed below if needed
        except (json.JSONDecodeError, KeyError, IndexError):
            return None

    def append(self, event: str, **fields) -> dict:
        with self._lock:
            fresh = self._last_line_hash()
            if fresh is not None and fresh[0] != self._last:       # another process wrote: follow the real tail
                self._last, self._n = self._tail()
            rec = {"ts": round(time.time(), 3), "event": event, **redact(fields), "prev": self._last}
            h = self._mac(rec)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps({"rec": rec, "hash": h}) + "\n")
            self._last, self._n = h, self._n + 1
            atomic_write(self.head_path, json.dumps({"n": self._n, "hash": h}), fsync=False)
            return rec

    @property
    def head(self) -> str:
        return self._last[:16]

    def verify(self) -> tuple[bool, int]:
        """(intact, entries). Never raises on a damaged file."""
        prev, n = GENESIS, 0
        try:
            lines = self.path.read_text().splitlines() if self.path.exists() else []
            for line in lines:
                if not line.strip():
                    continue
                obj = json.loads(line)
                if obj["rec"].get("prev") != prev or not hmac.compare_digest(self._mac(obj["rec"]), obj["hash"]):
                    return False, n
                prev, n = obj["hash"], n + 1
            if self.head_path.exists():
                head = json.loads(self.head_path.read_text())
                if head["n"] != n or head["hash"] != prev:        # tail truncated or rewritten
                    return False, n
            elif n:
                return False, n
        except (json.JSONDecodeError, KeyError, TypeError, ValueError, OSError):
            return False, n
        return True, n

    def tail(self, n: int = 50) -> list[dict]:
        out = []
        try:
            for line in self.path.read_text().splitlines()[-n:]:
                if line.strip():
                    out.append(json.loads(line)["rec"])
        except (json.JSONDecodeError, KeyError, OSError):
            pass
        return out
