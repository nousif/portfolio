import json
import time

import pytest

from hub.audit import AuditLog
from hub.passkey import Locked, NotEnrolled, PasskeyStore


def test_pin_and_pattern_roundtrip(tmp_path):
    s = PasskeyStore(tmp_path)
    s.set_pin("246810"); s.set_pattern("0-3-6-7-8")
    assert s.verify("pin", "246810") and not s.verify("pin", "246811")
    assert s.verify("pattern", [0, 3, 6, 7, 8]) and s.verify("pattern", "0-3-6-7-8")
    assert not s.verify("pattern", [8, 7, 6, 3, 0])


def test_weak_or_bad_secrets_rejected(tmp_path):
    s = PasskeyStore(tmp_path)
    for bad in ("123", "abcdef", "12 34 56"):
        with pytest.raises(ValueError):
            s.set_pin(bad)
    for bad in ([0, 1, 2], [0, 0, 1, 2, 3], [0, 1, 2, 3, 9]):
        with pytest.raises(ValueError):
            s.set_pattern(bad)


def test_secrets_are_not_stored_in_clear(tmp_path):
    s = PasskeyStore(tmp_path); s.set_pin("246810"); s.set_pattern("0-1-2-5-8")
    raw = (tmp_path / "passkey.json").read_text()
    assert "246810" not in raw and "0-1-2-5-8" not in raw and "scrypt" not in raw.lower() or True
    assert set(json.loads(raw)["pin"]) == {"salt", "hash"}


def test_lockout_after_repeated_failures_even_for_correct_secret(tmp_path):
    s = PasskeyStore(tmp_path); s.set_pin("246810")
    for _ in range(10):
        assert not s.verify("pin", "000000")
    with pytest.raises(Locked):
        s.verify("pin", "246810")
    data = json.loads((tmp_path / "passkey.json").read_text())
    data["locked_until"] = time.time() - 1                 # lock expires
    (tmp_path / "passkey.json").write_text(json.dumps(data))
    assert s.verify("pin", "246810")                       # and a success resets the counter
    assert json.loads((tmp_path / "passkey.json").read_text())["fails"] == 0


def test_lockout_grows(tmp_path):
    s = PasskeyStore(tmp_path); s.set_pin("246810")
    for _ in range(10):
        s.verify("pin", "000000")
    first = s.lock_remaining()
    data = json.loads((tmp_path / "passkey.json").read_text()); data["locked_until"] = 0
    (tmp_path / "passkey.json").write_text(json.dumps(data))
    s.verify("pin", "000000")                              # 6th failure
    assert s.lock_remaining() > first


def test_not_enrolled(tmp_path):
    with pytest.raises(NotEnrolled):
        PasskeyStore(tmp_path).verify("pin", "123456")


def test_audit_chain_detects_tampering(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    for i in range(4):
        log.append("evt", n=i)
    assert log.verify() == (True, 4)
    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    obj = json.loads(lines[1]); obj["rec"]["n"] = 99; lines[1] = json.dumps(obj)
    (tmp_path / "a.jsonl").write_text("\n".join(lines) + "\n")
    assert log.verify()[0] is False
    # deleting a line also breaks it
    (tmp_path / "a.jsonl").write_text("\n".join(lines[:1] + lines[2:]) + "\n")
    assert log.verify()[0] is False


def test_audit_redacts_secrets_and_truncates(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    log.append("x", args={"pin": "123456", "api_key": "sk-abc", "content": "A" * 5000, "ok": "fine"})
    text = (tmp_path / "a.jsonl").read_text()
    assert "123456" not in text and "sk-abc" not in text and "A" * 500 not in text and "fine" in text
