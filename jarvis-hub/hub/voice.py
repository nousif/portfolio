"""Optional PC voice loop: microphone -> speech-to-text -> wake word -> /api/say.

Heavy dependencies are imported lazily, so the hub runs without them:
  - speech-to-text: `faster_whisper` (pip install faster-whisper)
  - microphone:     `sounddevice`   (pip install sounddevice)
Only the standard library is needed for WAV handling, the wake word and posting.

Status: the WAV -> text path is covered by tests. The microphone path and the
wake word on a real PC are NOT verified here; run `python -m hub.voice --selftest`
on the PC to check the pieces you have installed.
"""
from __future__ import annotations

import argparse
import json
import re
import tempfile
import urllib.request
import wave
from pathlib import Path

WAKE_WORD = "jarvis"


class VoiceUnavailable(RuntimeError):
    """A voice dependency is missing; the message says what to install."""


def split_wake(text: str, wake: str = WAKE_WORD) -> str | None:
    """Return the command after the wake word, or None if the wake word is not present.
    Matches the wake word as a whole word at the start of the utterance (case-insensitive,
    ignoring leading punctuation)."""
    m = re.match(rf"^\W*{re.escape(wake)}\b[\s,:.!?-]*(.*)$", text.strip(), re.I | re.S)
    if not m:
        return None
    return m.group(1).strip()


def check_wav(path: str | Path) -> dict:
    """Validate a WAV file for speech-to-text: PCM, 16-bit, mono or stereo. Returns its format."""
    with wave.open(str(path), "rb") as w:
        info = {"channels": w.getnchannels(), "sample_width": w.getsampwidth(),
                "rate": w.getframerate(), "frames": w.getnframes()}
    if info["sample_width"] != 2 or info["channels"] not in (1, 2):
        raise ValueError("expected 16-bit mono or stereo PCM WAV")
    return info


def transcribe_wav(path: str | Path, engine=None) -> str:
    """Transcribe a WAV file. `engine` is a callable(path) -> str (used by tests); by default
    the lazily imported faster-whisper model is used."""
    check_wav(path)
    if engine is not None:
        return engine(str(path)).strip()
    try:
        from faster_whisper import WhisperModel          # lazy: optional dependency
    except ImportError as e:
        raise VoiceUnavailable("speech-to-text needs faster-whisper: pip install faster-whisper") from e
    model = WhisperModel("small", device="auto", compute_type="int8")
    segments, _ = model.transcribe(str(path))
    return " ".join(s.text for s in segments).strip()


def record_wav(seconds: float, path: str | Path, rate: int = 16000) -> Path:
    """Record from the default microphone to a 16-bit mono WAV. Lazy: needs sounddevice."""
    try:
        import sounddevice as sd                          # lazy: optional dependency
    except ImportError as e:
        raise VoiceUnavailable("microphone capture needs sounddevice: pip install sounddevice") from e
    frames = sd.rec(int(seconds * rate), samplerate=rate, channels=1, dtype="int16")
    sd.wait()
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate)
        w.writeframes(frames.tobytes())
    return Path(path)


def send_command(url: str, token: str, text: str, timeout: float = 60) -> dict:
    """POST the command to the hub's /api/say with the device token."""
    req = urllib.request.Request(url.rstrip("/") + "/api/say", method="POST",
                                 data=json.dumps({"text": text}).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:      # noqa: S310 - user-configured hub URL
        return json.loads(r.read().decode())


def handle_wav(path, url: str, token: str, engine=None, wake: str = WAKE_WORD) -> dict:
    """Transcribe, apply the wake word, and forward the command. Returns a small report."""
    text = transcribe_wav(path, engine)
    cmd = split_wake(text, wake)
    if cmd is None:
        return {"heard": text, "woke": False}
    if not cmd:
        return {"heard": text, "woke": True, "sent": False}
    return {"heard": text, "woke": True, "sent": True, "reply": send_command(url, token, cmd)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hub.voice")
    ap.add_argument("--wav", help="transcribe this WAV file instead of recording")
    ap.add_argument("--seconds", type=float, default=5, help="recording length when no --wav")
    ap.add_argument("--url", default="http://localhost:8787")
    ap.add_argument("--token", required=True, help="device token (from pairing)")
    ap.add_argument("--selftest", action="store_true", help="check optional dependencies only")
    a = ap.parse_args(argv)
    if a.selftest:
        for mod in ("faster_whisper", "sounddevice"):
            try:
                __import__(mod); print(f"{mod}: installed")
            except ImportError:
                print(f"{mod}: not installed")
        return 0
    try:
        path = a.wav or record_wav(a.seconds, Path(tempfile.gettempdir()) / "jarvis_utt.wav")
        print(json.dumps(handle_wav(path, a.url, a.token), indent=2))
        return 0
    except VoiceUnavailable as e:
        print(e); return 2


if __name__ == "__main__":
    raise SystemExit(main())
