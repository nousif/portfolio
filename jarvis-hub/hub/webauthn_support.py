"""Fingerprint / Windows Hello / Face ID approvals via WebAuthn.

User verification is REQUIRED, so the authenticator must check your biometric
or device PIN, not just that a device is present. The authentication challenge
is derived from the pending action's digest, so a fingerprint approval signs
that one action and cannot be replayed against another.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time

from .approvals import Pending
from .passkey import PasskeyStore


def settings() -> tuple[str, str]:
    return (os.environ.get("JARVIS_RP_ID", "localhost"),
            os.environ.get("JARVIS_ORIGIN", "http://localhost:8787"))


def action_challenge(p: Pending) -> bytes:
    return hashlib.sha256(f"{p.nonce}:{p.action.digest()}".encode()).digest()


class WebAuthnService:
    def __init__(self, store: PasskeyStore):
        self.store = store
        self._reg: dict[str, tuple[bytes, float]] = {}

    # ---- registration -------------------------------------------------
    def register_begin(self, name: str) -> tuple[str, dict]:
        from webauthn import generate_registration_options, options_to_json
        from webauthn.helpers.structs import (AuthenticatorAttachment, AuthenticatorSelectionCriteria,
                                              PublicKeyCredentialDescriptor, UserVerificationRequirement)
        from webauthn.helpers import base64url_to_bytes
        rp_id, _ = settings()
        existing = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["id"])) for c in self.store.webauthn_credentials()]
        opts = generate_registration_options(
            rp_id=rp_id, rp_name="Jarvis Hub", user_name="owner", user_display_name="Owner",
            user_id=b"jarvis-owner",
            authenticator_selection=AuthenticatorSelectionCriteria(
                authenticator_attachment=AuthenticatorAttachment.PLATFORM,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=existing)
        now = time.time()
        self._reg = {k: v for k, v in self._reg.items() if v[1] > now}
        if len(self._reg) >= 10:
            raise ValueError("too many registrations in progress")
        session = secrets.token_urlsafe(12)
        self._reg[session] = (opts.challenge, time.time() + 300)
        return session, json.loads(options_to_json(opts))

    def register_finish(self, session: str, credential: dict, name: str) -> dict:
        from webauthn import verify_registration_response
        from webauthn.helpers import bytes_to_base64url
        challenge, exp = self._reg.pop(session, (None, 0))
        if not challenge or exp < time.time():
            raise ValueError("registration expired")
        rp_id, origin = settings()
        v = verify_registration_response(credential=credential, expected_challenge=challenge,
                                         expected_rp_id=rp_id, expected_origin=origin,
                                         require_user_verification=True)
        creds = self.store.webauthn_credentials()
        entry = {"id": bytes_to_base64url(v.credential_id), "public_key": bytes_to_base64url(v.credential_public_key),
                 "sign_count": v.sign_count, "name": name[:60], "created": time.time()}
        creds.append(entry)
        self.store.save_webauthn_credentials(creds)
        return {"id": entry["id"][:8], "name": entry["name"]}

    # ---- authentication (approving one action) ------------------------------
    def auth_begin(self, p: Pending) -> dict:
        from webauthn import generate_authentication_options, options_to_json
        from webauthn.helpers import base64url_to_bytes
        from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
        creds = self.store.webauthn_credentials()
        if not creds:
            raise ValueError("no fingerprint enrolled")
        rp_id, _ = settings()
        opts = generate_authentication_options(
            rp_id=rp_id, challenge=action_challenge(p),
            allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["id"])) for c in creds],
            user_verification=UserVerificationRequirement.REQUIRED)
        return json.loads(options_to_json(opts))

    def auth_finish(self, p: Pending, credential: dict) -> bool:
        from webauthn import verify_authentication_response
        from webauthn.helpers import base64url_to_bytes
        rp_id, origin = settings()
        creds = self.store.webauthn_credentials()
        cid = credential.get("id")
        match = next((c for c in creds if c["id"] == cid), None)
        if not match:
            return False
        try:
            v = verify_authentication_response(
                credential=credential, expected_challenge=action_challenge(p),
                expected_rp_id=rp_id, expected_origin=origin,
                credential_public_key=base64url_to_bytes(match["public_key"]),
                credential_current_sign_count=match["sign_count"], require_user_verification=True)
        except Exception:
            return False
        match["sign_count"] = v.new_sign_count
        self.store.save_webauthn_credentials(creds)
        return True
