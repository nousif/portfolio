"""Owner-only commands, run on the PC. Passkeys are set here and nowhere else,
so a stolen phone token can never change them.

  python -m hub.cli set-pin            python -m hub.cli pair
  python -m hub.cli set-pattern        python -m hub.cli enroll-fingerprint
  python -m hub.cli devices / revoke   python -m hub.cli audit
  python -m hub.cli serve [--host 127.0.0.1] [--port 8787]
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from .app import build_hub, create_app


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hub.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("set-pin", "set-pattern", "pair", "enroll-fingerprint", "devices", "audit", "status", "doctor"):
        sub.add_parser(c)
    rv = sub.add_parser("revoke"); rv.add_argument("device_id")
    dr = sub.choices["doctor"]; dr.add_argument("--write", action="store_true"); dr.add_argument("--force", action="store_true")
    sv = sub.add_parser("serve"); sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--port", type=int, default=8787)
    a = ap.parse_args(argv)

    hub = build_hub(record_start=a.cmd == "serve")
    if a.cmd == "doctor":
        from .doctor import report, write_models
        from pathlib import Path
        text, info = report()
        print(text)
        if a.write:
            print(write_models(Path(__file__).resolve().parent.parent / "models.yaml", info["model"], a.force))
        return 0
    if a.cmd == "set-pin":
        p1, p2 = getpass.getpass("New PIN (digits, 6+): "), getpass.getpass("Repeat: ")
        if p1 != p2:
            print("PINs differ."); return 1
        hub.passkeys.set_pin(p1); hub.audit.append("passkey_set", method="pin"); print("PIN saved.")
    elif a.cmd == "set-pattern":
        print("Dots are numbered 0-8, left-to-right, top-to-bottom (the phone shows the same numbers). Enter 5+ dots, e.g. 0-1-2-5-8")
        p1, p2 = getpass.getpass("Pattern: "), getpass.getpass("Repeat: ")
        if p1 != p2:
            print("Patterns differ."); return 1
        hub.passkeys.set_pattern(p1); hub.audit.append("passkey_set", method="pattern"); print("Pattern saved.")
    elif a.cmd == "pair":
        print(f"Pairing code (valid 5 min, single use): {hub.codes.issue('pair')}")
    elif a.cmd == "enroll-fingerprint":
        print(f"Fingerprint enrol code (valid 5 min, single use): {hub.codes.issue('enroll')}")
        print("Enter it in the app on the device whose fingerprint / Windows Hello you want to register.")
    elif a.cmd == "devices":
        for d in hub.devices.list():
            print(d["id"], d["name"])
    elif a.cmd == "revoke":
        print(f"revoked {hub.devices.revoke(a.device_id)} device(s)")
    elif a.cmd == "audit":
        ok, n = hub.audit.verify()
        print(f"audit log: {n} entries, chain {'intact' if ok else 'BROKEN'}")
        for r in hub.audit.tail(15):
            print(r["ts"], r["event"], {k: v for k, v in r.items() if k not in ("ts", "event", "prev")})
    elif a.cmd == "status":
        print("passkeys:", hub.passkeys.enrolled(), "| policy:", hub.policy.source_sha[:12], "| rules:", len(hub.policy.rules))
    elif a.cmd == "serve":
        import uvicorn
        if "JARVIS_ORIGIN" not in os.environ:          # WebAuthn origin must match the port being served
            os.environ["JARVIS_ORIGIN"] = f"http://localhost:{a.port}"
        if a.host not in ("127.0.0.1", "localhost"):
            print("WARNING: listening beyond localhost. Only do this behind a private tunnel (e.g. Tailscale).", file=sys.stderr)
        uvicorn.run(create_app(hub), host=a.host, port=a.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
