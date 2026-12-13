"""Device pairing. The PC prints a one-time code, the phone trades it for a
revocable per-device token. Codes and tokens are stored hashed."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

from .util import atomic_write


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode(errors="surrogatepass")).hexdigest()


class _JsonFile:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = threading.RLock()

    def load(self) -> dict:
        try:
            return json.loads(self.path.read_text()) if self.path.exists() else {}
        except (json.JSONDecodeError, OSError):
            return {}

    def save(self, data: dict) -> None:
        atomic_write(self.path, json.dumps(data))


class OneTimeCodes(_JsonFile):
    """Purposes: 'pair' (add a device) and 'enroll' (add a fingerprint credential)."""

    def issue(self, purpose: str, ttl: int = 300) -> str:
        code = f"{secrets.randbelow(10**8):08d}"
        with self._lock:
            data = self.load()
            data[_sha(code)] = {"purpose": purpose, "expires": time.time() + ttl}
            self.save(data)
        return code

    def consume(self, code: str, purpose: str) -> bool:
        with self._lock:                                  # a code can be spent exactly once
            data = self.load()
            entry = data.pop(_sha(str(code)), None)
            self.save({k: v for k, v in data.items() if v["expires"] > time.time()})
            return bool(entry) and entry["purpose"] == purpose and entry["expires"] > time.time()


class Devices(_JsonFile):
    def add(self, name: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            data = self.load()
            data[_sha(token)] = {"name": name[:60], "created": time.time()}
            self.save(data)
        return token

    def check(self, token: str) -> dict | None:
        return self.load().get(_sha(token or ""))

    def list(self) -> list[dict]:
        return [{"id": k[:8], **v} for k, v in self.load().items()]

    def revoke(self, prefix: str) -> int:
        with self._lock:
            data = self.load()
            gone = [k for k in data if prefix and k.startswith(prefix)]
            for k in gone:
                del data[k]
            self.save(data)
            return len(gone)
