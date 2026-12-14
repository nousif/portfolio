"""HTTP API + the phone/PC web client."""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .agent import Agent
from .approvals import ApprovalBroker, ApprovalError
from .audit import AuditLog
from .auth import Devices, OneTimeCodes
from .ontology import Ontology
from .passkey import Locked, NotEnrolled, PasskeyStore
from .policy import Policy
from .providers import Provider, load_providers
from .router import Router, Stats
from .tools import ToolRunner, default_registry
from .webauthn_support import WebAuthnService

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Hub:
    home: Path
    policy: Policy
    audit: AuditLog
    passkeys: PasskeyStore
    broker: ApprovalBroker
    runner: ToolRunner
    agent: Agent
    router: Router
    providers: dict
    devices: Devices
    codes: OneTimeCodes
    webauthn: WebAuthnService


def build_hub(home: Path | None = None, providers: dict[str, Provider] | None = None, record_start: bool = True,
              policy_path: Path | None = None) -> Hub:
    home = Path(home or os.environ.get("JARVIS_HOME") or Path.home() / ".jarvis-hub")
    home.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(home, 0o700)
    except OSError:
        pass
    policy_path = Path(policy_path or os.environ.get("JARVIS_POLICY") or ROOT / "policy.yaml")
    models_path = Path(os.environ.get("JARVIS_MODELS") or ROOT / "models.yaml")
    policy = Policy.load(policy_path, protected_rw=[home],
                         protected_w=[ROOT, models_path, ROOT.parent / ".git", ROOT / ".git"])
    audit = AuditLog(home / "audit.jsonl")
    passkeys = PasskeyStore(home)
    broker = ApprovalBroker(passkeys)
    runner = ToolRunner(default_registry(), policy, broker, audit)
    if policy.workspace_roots:
        from .util import resolve_path
        runner.default_cwd = resolve_path(policy.workspace_roots[0])
    router = Router(Stats(home / "stats.json"))
    providers = providers if providers is not None else load_providers(models_path)
    agent = Agent(router, providers, runner, Ontology.load(ROOT / "ontology.json"), audit)
    if record_start:
        audit.append("hub_start", policy_sha=policy.source_sha[:16], rules=len(policy.rules))
    return Hub(home, policy, audit, passkeys, broker, runner, agent, router, providers,
               Devices(home / "devices.json"), OneTimeCodes(home / "codes.json"), WebAuthnService(passkeys))


# ---------------------------------------------------------------- request models
class PairIn(BaseModel):
    code: str
    name: str = Field(default="device", max_length=60)

class SayIn(BaseModel):
    text: str = Field(max_length=4000)
    labels: list[str] = []
    has_image: bool = False

class ActIn(BaseModel):
    tool: str
    args: dict = {}
    labels: list[str] = []

class ApproveIn(BaseModel):
    challenge_id: str
    method: str                      # pin | pattern
    secret: str | list[int]

class ChallengeIn(BaseModel):
    challenge_id: str

class WebAuthnFinishIn(BaseModel):
    challenge_id: str
    credential: dict

class RegBeginIn(BaseModel):
    enroll_code: str

class RegFinishIn(BaseModel):
    session: str
    credential: dict
    name: str = Field(default="fingerprint", max_length=60)


class _TooLarge(Exception):
    pass


class BodyLimit:
    """Pure ASGI middleware: rejects a request whose body exceeds `limit` bytes, whether it
    declared a Content-Length or streamed it chunked."""

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        for k, v in scope.get("headers", []):
            if k == b"content-length" and v.isdigit() and int(v) > self.limit:
                return await self._reject(scope, receive, send)
        total, started = 0, [False]

        async def counting_receive():
            nonlocal total
            msg = await receive()
            if msg["type"] == "http.request":
                total += len(msg.get("body", b""))
                if total > self.limit:
                    raise _TooLarge()
            return msg

        async def tracking_send(msg):
            if msg["type"] == "http.response.start":
                started[0] = True
            await send(msg)

        try:
            await self.app(scope, counting_receive, tracking_send)
        except _TooLarge:
            if not started[0]:
                await self._reject(scope, receive, send)

    @staticmethod
    async def _reject(scope, receive, send):
        await JSONResponse({"detail": "request too large"}, status_code=413)(scope, receive, send)


def bearer_token(authorization: str | None) -> str:
    """Token from an `Authorization: Bearer <token>` header; the scheme is case-insensitive
    and required. A bare token is not accepted."""
    if not authorization or authorization[:7].lower() != "bearer ":
        return ""
    return authorization[7:].strip()


def create_app(hub: Hub) -> FastAPI:
    app = FastAPI(title="Jarvis Hub", docs_url=None, redoc_url=None, openapi_url=None)
    pair_fails: list[float] = []
    pair_lock = threading.Lock()
    hosts = [h.strip() for h in os.environ.get("JARVIS_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]
    app.add_middleware(GZipMiddleware, minimum_size=800)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)      # blocks DNS-rebinding

    app.add_middleware(BodyLimit, limit=1_000_000)                     # counts bytes, chunked or not

    @app.middleware("http")
    async def guard(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        return resp

    def device(authorization: str | None = Header(default=None)) -> dict:
        token = bearer_token(authorization)
        d = hub.devices.check(token)
        if not d:
            raise HTTPException(401, "unpaired device")
        return d

    def finish(pending) -> dict:
        res = hub.runner.run_approved(pending)
        return {"approved": True, "method": pending.method, "result": res.public()}

    # -- pairing ----------------------------------------------------------------
    @app.post("/api/pair")
    def pair(body: PairIn):
        now = time.time()
        with pair_lock:                                   # limiter + code check are one atomic step
            pair_fails[:] = [t for t in pair_fails if now - t < 60]
            if len(pair_fails) >= 5:
                raise HTTPException(429, "too many attempts, wait a minute")
            if not hub.codes.consume(body.code, "pair"):
                pair_fails.append(now)
                raise HTTPException(403, "invalid or expired code")
        token = hub.devices.add(body.name)
        hub.audit.append("device_paired", name=body.name)
        return {"token": token}

    # -- status ------------------------------------------------------------------
    @app.get("/api/status")
    def status(_: dict = Depends(device)):
        ok, n = hub.audit.verify()
        return {"passkeys": hub.passkeys.enrolled(), "lock_seconds": int(hub.passkeys.lock_remaining()),
                "models": {t: p.available() for t, p in hub.providers.items()},
                "tools": hub.runner.registry.names(), "policy_sha": hub.policy.source_sha[:12],
                "audit_intact": ok, "audit_lines": n, "audit_head": hub.audit.head,
                "pending": [p.public() for p in hub.broker.pending()]}

    # -- talking to the assistant -------------------------------------------------------
    # Slow model calls share a few slots. When they are full, new chats get 503 at once, so
    # approve, deny and status (which must stay fast) are never queued behind them.
    slow = threading.BoundedSemaphore(int(os.environ.get("JARVIS_MAX_CHATS", "4")))
    app.state.slow = slow

    @app.post("/api/say")
    def say(body: SayIn, d: dict = Depends(device)):
        if not slow.acquire(blocking=False):
            raise HTTPException(503, "Busy with other requests. Try again in a moment.")
        try:
            hub.audit.append("say", device=d["name"], chars=len(body.text), labels=body.labels)
            return hub.agent.run(body.text, frozenset(body.labels), body.has_image).public()
        finally:
            slow.release()

    @app.post("/api/act")
    def act(body: ActIn, d: dict = Depends(device)):
        return hub.runner.call(body.tool, body.args, labels=frozenset(body.labels), source=f"api:{d['name']}").public()

    # -- approvals -----------------------------------------------------------------------
    @app.get("/api/pending")
    def pending(_: dict = Depends(device)):
        return [p.public() for p in hub.broker.pending()]

    # Per-device throttle: a device that guesses wrong is locked first, and the owner's
    # other devices keep working. Only the shared ceiling in passkey.py locks everyone.
    dev_throttle: dict[str, list] = {}

    @app.post("/api/approve")
    def approve(body: ApproveIn, d: dict = Depends(device)):
        key = f"{d['name']}:{d.get('created')}"
        st = dev_throttle.setdefault(key, [0, 0.0])
        if st[1] > time.time():
            return JSONResponse({"error": "locked", "seconds": int(st[1] - time.time()) + 1}, status_code=423)
        try:
            p = hub.broker.approve_secret(body.challenge_id, body.method, body.secret)
        except Locked as e:
            hub.audit.append("approve_locked", challenge=body.challenge_id, device=d["name"])
            return JSONResponse({"error": "locked", "seconds": int(e.seconds) + 1}, status_code=423)
        except NotEnrolled:
            raise HTTPException(409, f"{body.method} not set up on the PC")
        except ApprovalError as e:
            hub.audit.append("approve_failed", challenge=body.challenge_id, method=body.method,
                             device=d["name"], reason=str(e))
            if str(e) == "wrong passkey":
                st[0] += 1
                if st[0] >= 5:
                    st[1] = time.time() + min(3600, 60 * 2 ** min(st[0] - 5, 6))
                    hub.audit.append("device_throttled", device=d["name"], fails=st[0])
                    return JSONResponse({"error": "locked", "seconds": int(st[1] - time.time()) + 1}, status_code=423)
                rem = hub.passkeys.lock_remaining()
                if rem > 0:                                   # this wrong try started a lockout
                    return JSONResponse({"error": "locked", "seconds": int(rem) + 1}, status_code=423)
                left = hub.passkeys.attempts_left()
                noun = "try" if left == 1 else "tries"
                raise HTTPException(403, f"Wrong passkey. {left} {noun} left before a lockout.")
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))
        st[0] = 0
        return finish(p)

    @app.post("/api/deny")
    def deny(body: ChallengeIn, d: dict = Depends(device)):
        try:
            p = hub.broker.deny(body.challenge_id)
        except ApprovalError as e:
            raise HTTPException(404, str(e))
        hub.audit.append("challenge_denied", challenge=p.id, device=d["name"])
        return {"status": p.status}

    # -- fingerprint (WebAuthn) ---------------------------------------------------------------
    @app.post("/api/webauthn/register/begin")
    def reg_begin(body: RegBeginIn, _: dict = Depends(device)):
        if not hub.codes.consume(body.enroll_code, "enroll"):
            raise HTTPException(403, "invalid or expired enrol code")
        session, options = hub.webauthn.register_begin("owner")
        return {"session": session, "options": options}

    @app.post("/api/webauthn/register/finish")
    def reg_finish(body: RegFinishIn, d: dict = Depends(device)):
        try:
            out = hub.webauthn.register_finish(body.session, body.credential, body.name)
        except Exception as e:
            raise HTTPException(400, f"registration failed: {type(e).__name__}")
        hub.audit.append("fingerprint_enrolled", name=body.name, device=d["name"])
        return out

    @app.post("/api/webauthn/auth/begin")
    def auth_begin(body: ChallengeIn, _: dict = Depends(device)):
        try:
            p = hub.broker.get(body.challenge_id)
            if p.status != "pending" or not p.overridable:
                raise ApprovalError(f"challenge is {p.status}" if p.status != "pending" else "cannot be overridden")
            return hub.webauthn.auth_begin(p)
        except (ApprovalError, ValueError) as e:
            raise HTTPException(400, str(e))

    @app.post("/api/webauthn/auth/finish")
    def auth_finish(body: WebAuthnFinishIn, d: dict = Depends(device)):
        if hub.passkeys.lock_remaining() > 0:
            return JSONResponse({"error": "locked", "seconds": int(hub.passkeys.lock_remaining()) + 1}, status_code=423)
        try:
            p = hub.broker.get(body.challenge_id)
            if p.status != "pending" or not p.overridable:
                raise ApprovalError("challenge not open")
        except ApprovalError as e:
            raise HTTPException(400, str(e))
        ok = hub.webauthn.auth_finish(p, body.credential)
        hub.passkeys.record_result(ok)
        if not ok:
            hub.audit.append("approve_failed", challenge=p.id, method="webauthn", device=d["name"])
            raise HTTPException(403, "fingerprint not accepted")
        try:
            hub.broker.approve_verified(p.id, "fingerprint")
        except ApprovalError as e:                         # lost a race with another approval
            raise HTTPException(403, str(e))
        return finish(p)

    app.mount("/", StaticFiles(directory=ROOT / "web", html=True), name="web")
    return app
