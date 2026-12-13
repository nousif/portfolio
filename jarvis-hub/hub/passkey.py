"""Passkey store: PIN and pattern (scrypt-hashed, rate-limited) plus WebAuthn
credentials for fingerprint / Windows Hello / Face ID.

Secrets are never stored or logged in clear text. Enrolment is done only on the
PC via the CLI, so a stolen phone token cannot change the passkey.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path

from .util import atomic_write

SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)
MIN_PIN = 6
MIN_PATTERN = 5
MAX_FAILS = 10           # shared ceiling; each device is throttled far sooner (see app.py)
BASE_LOCK = 30           # seconds, doubles with each further failure
MAX_LOCK = 3600


class Locked(Exception):
    def __init__(self, seconds: float):
        super().__init__(f"locked for {int(seconds) + 1}s")
        self.seconds = seconds


class NotEnrolled(Exception):
    pass


def _hash(secret: str, salt: bytes) -> bytes:
    return hashlib.scrypt(secret.encode(errors="surrogatepass"), salt=salt, **SCRYPT)


def normalise_pin(pin: str) -> str:
    pin = str(pin).strip()
    if not pin.isdigit():
        raise ValueError("PIN must be digits only")
    return pin


def normalise_pattern(pattern) -> str:
    """Pattern = ordered dots 0-8 on a 3x3 grid, e.g. [0,1,2,5,8] or '0-1-2-5-8'."""
    if isinstance(pattern, str):
        pattern = [int(x) for x in pattern.replace(",", "-").split("-") if x != ""]
    pattern = [int(x) for x in pattern]
    if any(not 0 <= x <= 8 for x in pattern) or len(set(pattern)) != len(pattern):
        raise ValueError("pattern must use each dot 0-8 at most once")
    return "-".join(str(x) for x in pattern)


class PasskeyStore:
    def __init__(self, home: Path):
        self.path = Path(home) / "passkey.json"
        self.wa_path = Path(home) / "webauthn.json"
        self._lock = threading.RLock()      # one verification at a time: no parallel guessing
        Path(home).mkdir(parents=True, exist_ok=True)

    # -- persistence --------------------------------------------------
    def _load(self) -> dict:
        if self.path.exists():
            try:
                return json.loads(self.path.read_text())
            except (ValueError, OSError):
                return {"fails": 0, "locked_until": 0.0}
        return {"fails": 0, "locked_until": 0.0}

    def _save(self, data: dict) -> None:
        atomic_write(self.path, json.dumps(data))

    # -- enrolment (CLI only) ------------------------------------------
    def _set(self, method: str, normalised: str) -> None:
        data = self._load()
        salt = secrets.token_bytes(16)
        data[method] = {"salt": salt.hex(), "hash": _hash(normalised, salt).hex()}
        data["fails"], data["locked_until"] = 0, 0.0
        self._save(data)

    def set_pin(self, pin: str) -> None:
        pin = normalise_pin(pin)
        if len(pin) < MIN_PIN:
            raise ValueError(f"PIN must be at least {MIN_PIN} digits")
        self._set("pin", pin)

    def set_pattern(self, pattern) -> None:
        pat = normalise_pattern(pattern)
        if len(pat.split("-")) < MIN_PATTERN:
            raise ValueError(f"pattern must connect at least {MIN_PATTERN} dots")
        self._set("pattern", pat)

    def enrolled(self) -> dict:
        d = self._load()
        return {"pin": "pin" in d, "pattern": "pattern" in d, "webauthn": bool(self.webauthn_credentials())}

    # -- verification ---------------------------------------------------
    def attempts_left(self) -> int:
        d = self._load()
        return 0 if self.lock_remaining() > 0 else max(0, MAX_FAILS - d.get("fails", 0))

    def lock_remaining(self) -> float:
        return max(0.0, self._load().get("locked_until", 0.0) - time.time())

    def verify(self, method: str, secret) -> bool:
        with self._lock:
            return self._verify(method, secret)

    def _verify(self, method: str, secret) -> bool:
        if method not in ("pin", "pattern"):
            raise ValueError("unknown method")
        remaining = self.lock_remaining()
        if remaining > 0:
            raise Locked(remaining)
        data = self._load()
        entry = data.get(method)
        if not entry:
            raise NotEnrolled(method)
        try:
            norm = normalise_pin(secret) if method == "pin" else normalise_pattern(secret)
            ok = hmac.compare_digest(_hash(norm, bytes.fromhex(entry["salt"])), bytes.fromhex(entry["hash"]))
        except (ValueError, TypeError):
            ok = False
        self.record_result(ok)
        return ok

    def record_result(self, ok: bool) -> None:
        """Shared by every method so WebAuthn failures count toward the same lockout."""
        with self._lock:
            data = self._load()
            if ok:
                data["fails"], data["locked_until"] = 0, 0.0
            else:
                data["fails"] = data.get("fails", 0) + 1
                if data["fails"] >= MAX_FAILS:
                    lock = min(MAX_LOCK, BASE_LOCK * 2 ** min(data["fails"] - MAX_FAILS, 20))
                    data["locked_until"] = time.time() + lock
            self._save(data)

    # -- webauthn credential store -----------------------------------------
    def webauthn_credentials(self) -> list[dict]:
        if self.wa_path.exists():
            try:
                return json.loads(self.wa_path.read_text())
            except (ValueError, OSError):
                return []
        return []

    def save_webauthn_credentials(self, creds: list[dict]) -> None:
        with self._lock:
            atomic_write(self.wa_path, json.dumps(creds))
