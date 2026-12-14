"""Pending approvals.

A gated action is parked here with a digest of exactly what was asked. Approval
runs *that stored action*, never a resubmitted one, so an approval for
"read notes.txt" can't be reused to run something else. Each approval is single
use and expires.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field

from .passkey import Locked, NotEnrolled, PasskeyStore
from .policy import Action, Decision


@dataclass
class Pending:
    id: str
    action: Action
    rules: list
    created: float
    expires: float
    digest: str = ""
    status: str = "pending"          # pending | approved | executed | denied | expired
    method: str | None = None
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))

    @property
    def overridable(self) -> bool:
        return all(r.override != "never" for r in self.rules)

    def public(self) -> dict:
        return {
            "challenge_id": self.id,
            "status": self.status,
            "summary": self.action.summary(),
            "action_digest": self.action.digest(),
            "rules": [r.to_public() for r in self.rules],
            "expires_in": max(0, int(self.expires - time.time())),
        }


class ApprovalError(Exception):
    pass


class ApprovalBroker:
    def __init__(self, passkeys: PasskeyStore, ttl: int = 120, max_pending: int = 20):
        self.passkeys, self.ttl, self.max_pending = passkeys, ttl, max_pending
        self._items: dict[str, Pending] = {}
        self._lock = threading.RLock()     # approve/take must be atomic: one approval, one run

    def _sweep(self) -> None:
        now = time.time()
        for p in self._items.values():
            if p.status == "pending" and p.expires < now:
                p.status = "expired"
        # drop finished items after a while to bound memory
        for pid in [k for k, p in self._items.items() if p.status != "pending" and p.expires + 600 < now]:
            del self._items[pid]

    def create(self, action: Action, decision: Decision) -> Pending:
        with self._lock:
            return self._create(action, decision)

    def _create(self, action: Action, decision: Decision) -> Pending:
        self._sweep()
        now = time.time()
        digest = action.digest()
        for p in self._items.values():                      # identical pending action: reuse it
            if p.status == "pending" and p.digest == digest and p.expires > now:
                return p
        if sum(1 for p in self._items.values() if p.status == "pending") >= self.max_pending:
            raise ApprovalError("too many pending approvals")
        p = Pending(secrets.token_urlsafe(9), action, list(decision.rules), now, now + self.ttl,
                    digest=action.digest())
        self._items[p.id] = p
        return p

    def get(self, pid: str) -> Pending:
        self._sweep()
        p = self._items.get(pid)
        if not p:
            raise ApprovalError("unknown challenge")
        return p

    def pending(self) -> list[Pending]:
        self._sweep()
        return [p for p in self._items.values() if p.status == "pending"]

    def deny(self, pid: str) -> Pending:
        with self._lock:
            p = self.get(pid)
            if p.status == "pending":
                p.status = "denied"
            return p

    def approve_secret(self, pid: str, method: str, secret) -> Pending:
        """Approve with PIN or pattern. Raises ApprovalError / Locked / NotEnrolled."""
        with self._lock:
            p = self.get(pid)
            self._require_open(p)
            if not self.passkeys.verify(method, secret):   # counts toward lockout
                raise ApprovalError("wrong passkey")
            return self._mark_approved(p, method)

    def approve_verified(self, pid: str, method: str) -> Pending:
        """Called once another verifier (WebAuthn) has already checked the user."""
        with self._lock:
            p = self.get(pid)
            self._require_open(p)
            return self._mark_approved(p, method)

    def _require_open(self, p: Pending) -> None:
        if p.status != "pending":
            raise ApprovalError(f"challenge is {p.status}")
        if not p.overridable:
            raise ApprovalError("this rule cannot be overridden")

    def _mark_approved(self, p: Pending, method: str) -> Pending:
        p.status, p.method = "approved", method
        return p

    def take(self, p: Pending) -> Action:
        """Single-use: hand over the approved action exactly once."""
        with self._lock:
            if p.status != "approved":
                raise ApprovalError("not approved")
            if p.action.digest() != p.digest:           # the stored action was altered after it was shown
                p.status = "denied"
                raise ApprovalError("action changed after approval was requested")
            p.status = "executed"
            return p.action
