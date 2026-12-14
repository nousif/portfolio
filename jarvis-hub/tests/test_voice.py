import wave

import pytest

from hub import voice


def _wav(path, channels=1, width=2, rate=16000):
    with wave.open(str(path), "wb") as w:
        w.setnchannels(channels); w.setsampwidth(width); w.setframerate(rate)
        w.writeframes(b"\x00" * width * (rate // 10) * channels)
    return path


def test_split_wake_extracts_command_and_ignores_other_speech():
    assert voice.split_wake("Jarvis, turn on the lights") == "turn on the lights"
    assert voice.split_wake("jarvis.") == ""
    assert voice.split_wake("hey jarvis do x") is None
    assert voice.split_wake("jarvisbot do x") is None


def test_check_wav_rejects_non_pcm16(tmp_path):
    ok = _wav(tmp_path / "a.wav")
    assert voice.check_wav(ok)["sample_width"] == 2
    bad = _wav(tmp_path / "b.wav", width=1)
    with pytest.raises(ValueError):
        voice.check_wav(bad)


def test_transcribe_uses_supplied_engine_without_optional_deps(tmp_path):
    f = _wav(tmp_path / "u.wav")
    assert voice.transcribe_wav(f, engine=lambda p: "  Jarvis what time is it  ") == "Jarvis what time is it"


def test_handle_wav_forwards_only_after_wake_word(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(voice, "send_command", lambda url, tok, text, timeout=60: sent.append(text) or {"ok": 1})
    f = _wav(tmp_path / "u.wav")
    r = voice.handle_wav(f, "http://x", "t", engine=lambda p: "jarvis open the notes")
    assert r["woke"] and r["sent"] and sent == ["open the notes"]
    r2 = voice.handle_wav(f, "http://x", "t", engine=lambda p: "someone else talking")
    assert not r2["woke"] and sent == ["open the notes"]


def test_missing_optional_dependency_gives_install_hint(tmp_path, monkeypatch):
    import builtins
    real = builtins.__import__
    def fake(name, *a, **k):
        if name == "faster_whisper":
            raise ImportError(name)
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(voice.VoiceUnavailable, match="pip install faster-whisper"):
        voice.transcribe_wav(_wav(tmp_path / "u.wav"))
