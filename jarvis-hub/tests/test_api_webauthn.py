import base64
import hashlib
import json
import os

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from hub.app import create_app

ORIGIN, RP = "http://localhost:8787", "localhost"
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
unb64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeAuthenticator:
    """A software 'fingerprint reader': EC P-256 key, none-attestation, user verification set."""
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = os.urandom(32)
        self.counter = 0

    def register(self, options):
        pub = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: pub.x.to_bytes(32, "big"), -3: pub.y.to_bytes(32, "big")})
        auth = (hashlib.sha256(RP.encode()).digest() + bytes([0x45]) + (0).to_bytes(4, "big") + bytes(16)
                + len(self.cred_id).to_bytes(2, "big") + self.cred_id + cose)
        cd = json.dumps({"type": "webauthn.create", "challenge": options["challenge"], "origin": ORIGIN, "crossOrigin": False}).encode()
        return {"id": b64(self.cred_id), "rawId": b64(self.cred_id), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": b64(cd), "transports": ["internal"],
                             "attestationObject": b64(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth}))}}

    def assertion(self, options, key=None, counter=None, uv=True):
        self.counter = counter if counter is not None else self.counter + 1
        auth = hashlib.sha256(RP.encode()).digest() + bytes([0x05 if uv else 0x01]) + self.counter.to_bytes(4, "big")
        cd = json.dumps({"type": "webauthn.get", "challenge": options["challenge"], "origin": ORIGIN, "crossOrigin": False}).encode()
        sig = (key or self.key).sign(auth + hashlib.sha256(cd).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": b64(self.cred_id), "rawId": b64(self.cred_id), "type": "public-key", "clientExtensionResults": {},
                "response": {"clientDataJSON": b64(cd), "authenticatorData": b64(auth), "signature": b64(sig), "userHandle": None}}


@pytest.fixture
def api(hub):
    c = TestClient(create_app(hub))
    tok = c.post("/api/pair", json={"code": hub.codes.issue("pair"), "name": "phone"}).json()["token"]
    c.headers["Authorization"] = "Bearer " + tok
    return c


def gated(api, ws, name=".env"):
    (ws / name).write_text("secret-content")
    return api.post("/api/act", json={"tool": "fs_read", "args": {"path": str(ws / name)}}).json()


def test_requires_pairing_and_codes_are_single_use(hub):
    c = TestClient(create_app(hub))
    assert c.get("/api/status").status_code == 401
    assert c.post("/api/act", json={"tool": "get_time"}).status_code == 401
    code = hub.codes.issue("pair")
    assert c.post("/api/pair", json={"code": code, "name": "a"}).status_code == 200
    assert c.post("/api/pair", json={"code": code, "name": "b"}).status_code == 403
    assert c.post("/api/pair", json={"code": hub.codes.issue("enroll"), "name": "c"}).status_code == 403   # wrong purpose


def test_pairing_is_rate_limited(hub):
    c = TestClient(create_app(hub))
    codes = [c.post("/api/pair", json={"code": f"{i:08d}", "name": "x"}).status_code for i in range(7)]
    assert codes[:5] == [403] * 5 and codes[5:] == [429, 429]


def test_allowed_gated_and_never_over_http(api, ws, hub):
    assert api.post("/api/act", json={"tool": "get_time"}).json()["status"] == "ok"
    g = gated(api, ws)
    assert g["status"] == "needs_approval" and g["rules"]
    n = api.post("/api/act", json={"tool": "fs_write", "args": {"path": str(hub.home / "passkey.json"), "content": "x"}}).json()
    assert n["status"] == "denied"


def test_approve_with_pin_runs_exact_action_and_wrong_pin_locks(api, ws):
    g = gated(api, ws)
    r = api.post("/api/approve", json={"challenge_id": g["challenge_id"], "method": "pin", "secret": "111111"})
    assert r.status_code == 403
    ok = api.post("/api/approve", json={"challenge_id": g["challenge_id"], "method": "pin", "secret": "482913"})
    assert ok.status_code == 200 and "secret-content" in ok.json()["result"]["output"]
    again = api.post("/api/approve", json={"challenge_id": g["challenge_id"], "method": "pin", "secret": "482913"})
    assert again.status_code == 403
    g2 = gated(api, ws)
    codes = [api.post("/api/approve", json={"challenge_id": g2["challenge_id"], "method": "pin", "secret": "000000"}).status_code for _ in range(6)]
    assert codes[:4] == [403] * 4 and codes[4] == 423
    locked = api.post("/api/approve", json={"challenge_id": g2["challenge_id"], "method": "pin", "secret": "482913"})
    assert locked.status_code == 423


def test_bad_inputs_are_4xx_not_500(api, ws):
    for body in ({}, {"tool": 5}, {"tool": "fs_read", "args": "x"}, {"tool": "fs_read", "args": {"path": 5}}):
        assert api.post("/api/act", json=body).status_code in (200, 422)
    assert api.post("/api/approve", json={"challenge_id": "nope", "method": "pin", "secret": "1"}).status_code == 403
    assert api.post("/api/approve", json={"challenge_id": "x", "method": "bogus", "secret": "1"}).status_code in (400, 403)
    assert api.post("/api/approve", json={"challenge_id": "x", "method": "pin", "secret": {"a": 1}}).status_code == 422
    assert api.post("/api/webauthn/auth/begin", json={"challenge_id": "nope"}).status_code == 400
    assert api.get("/api/pending").status_code == 200


def test_host_header_and_size_limits(hub, api):
    assert TestClient(create_app(hub), base_url="http://evil.example").get("/api/status").status_code == 400   # DNS rebinding
    assert api.post("/api/say", content=b"x" * 1_100_000, headers={"content-type": "application/json"}).status_code == 413


def test_status_survives_a_corrupt_audit_log(api, hub):
    hub.audit.path.write_text("garbage")
    r = api.get("/api/status")
    assert r.status_code == 200 and r.json()["audit_intact"] is False


def test_static_mount_has_no_traversal(api):
    assert api.get("/..%2f..%2fpolicy.yaml").status_code in (400, 404)
    assert api.get("/../hub/app.py").status_code in (400, 404)
    assert "default-src 'self'" in api.get("/").headers["content-security-policy"]


# ----------------------------- fingerprint (WebAuthn), end to end -------------------------

def enroll(api, hub, dev):
    r = api.post("/api/webauthn/register/begin", json={"enroll_code": hub.codes.issue("enroll")})
    assert r.status_code == 200, r.text
    b = r.json()
    f = api.post("/api/webauthn/register/finish", json={"session": b["session"], "credential": dev.register(b["options"]), "name": "test"})
    assert f.status_code == 200, f.text


def test_fingerprint_enrol_and_approve(api, hub, ws):
    dev = FakeAuthenticator()
    enroll(api, hub, dev)
    assert hub.passkeys.enrolled()["webauthn"]
    g = gated(api, ws)
    opts = api.post("/api/webauthn/auth/begin", json={"challenge_id": g["challenge_id"]}).json()
    r = api.post("/api/webauthn/auth/finish", json={"challenge_id": g["challenge_id"], "credential": dev.assertion(opts)})
    assert r.status_code == 200 and r.json()["method"] == "fingerprint" and "secret-content" in r.json()["result"]["output"]


def test_fingerprint_rejections(api, hub, ws):
    dev = FakeAuthenticator(); enroll(api, hub, dev)
    g1, g2 = gated(api, ws, ".env"), gated(api, ws, ".env.two")
    o1 = api.post("/api/webauthn/auth/begin", json={"challenge_id": g1["challenge_id"]}).json()
    o2 = api.post("/api/webauthn/auth/begin", json={"challenge_id": g2["challenge_id"]}).json()
    assert o1["challenge"] != o2["challenge"]
    # a valid signature for challenge 1 cannot approve action 2
    assert api.post("/api/webauthn/auth/finish", json={"challenge_id": g2["challenge_id"], "credential": dev.assertion(o1)}).status_code == 403
    # attacker's own key
    assert api.post("/api/webauthn/auth/finish", json={"challenge_id": g2["challenge_id"],
                    "credential": dev.assertion(o2, key=ec.generate_private_key(ec.SECP256R1()))}).status_code == 403
    # authenticator that did not verify the user (no UV flag)
    assert api.post("/api/webauthn/auth/finish", json={"challenge_id": g2["challenge_id"], "credential": dev.assertion(o2, uv=False)}).status_code == 403
    # good one, then the same assertion replayed on a fresh challenge, and a rolled-back counter
    ok = api.post("/api/webauthn/auth/finish", json={"challenge_id": g1["challenge_id"], "credential": dev.assertion(o1, counter=5)})
    assert ok.status_code == 200
    g3 = gated(api, ws, ".env.three")
    o3 = api.post("/api/webauthn/auth/begin", json={"challenge_id": g3["challenge_id"]}).json()
    assert api.post("/api/webauthn/auth/finish", json={"challenge_id": g3["challenge_id"], "credential": dev.assertion(o3, counter=3)}).status_code == 403


def test_fingerprint_failures_feed_the_shared_lockout(api, hub, ws):
    dev = FakeAuthenticator(); enroll(api, hub, dev)
    g = gated(api, ws)
    o = api.post("/api/webauthn/auth/begin", json={"challenge_id": g["challenge_id"]}).json()
    bad = ec.generate_private_key(ec.SECP256R1())
    codes = [api.post("/api/webauthn/auth/finish", json={"challenge_id": g["challenge_id"], "credential": dev.assertion(o, key=bad)}).status_code
             for _ in range(11)]
    assert codes[:10] == [403] * 10 and codes[10] == 423
    assert api.post("/api/approve", json={"challenge_id": g["challenge_id"], "method": "pin", "secret": "482913"}).status_code == 423


def test_enrolment_needs_a_cli_issued_code(api):
    assert api.post("/api/webauthn/register/begin", json={"enroll_code": "12345678"}).status_code == 403


def test_saturated_chat_slots_do_not_block_approvals_or_status(api, hub, ws):
    g = gated(api, ws)
    slow = api.app.state.slow
    held = 0
    while slow.acquire(blocking=False):
        held += 1
    try:
        r = api.post("/api/say", json={"text": "hello"})
        assert r.status_code == 503
        assert api.get("/api/status").status_code == 200
        assert api.post("/api/approve", json={"challenge_id": g["challenge_id"], "method": "pin", "secret": "482913"}).status_code == 200
    finally:
        for _ in range(held):
            slow.release()


def test_one_device_cannot_lock_out_the_owners_other_device(hub, api, ws):
    """A paired device guessing wrong is throttled; the owner's other device still approves."""
    c2 = TestClient(create_app(hub))
    c2.headers["Authorization"] = "Bearer " + c2.post("/api/pair", json={"code": hub.codes.issue("pair"), "name": "owner-pc"}).json()["token"]
    g = gated(api, ws)
    codes = [api.post("/api/approve", json={"challenge_id": g["challenge_id"], "method": "pin", "secret": "000000"}).status_code for _ in range(6)]
    assert codes[4] == 423 and codes[5] == 423                    # attacker device locked
    g2 = gated(c2, ws, ".env.owner")
    ok = c2.post("/api/approve", json={"challenge_id": g2["challenge_id"], "method": "pin", "secret": "482913"})
    assert ok.status_code == 200, ok.text                         # owner's device unaffected
