# Jarvis hub build plan (checklist)

Tick an item only after its tests pass and it is committed.

- [x] 1. README with Windows quickstart, Tailscale HTTPS notes, `serve --port` origin fix
- [x] 2. `hub.cli doctor`: read-only hardware probe, writes `models.yaml`
- [x] 3. Load isolation: bounded semaphore on `/api/say` (503 when saturated)
- [x] 4. Lockout: per-device throttle after 5 wrong PINs, shared limit 10
- [x] 5. Router cues: "all my"/"whole", should/how/best/fix/translate, CJK by characters
- [x] 6. LOW findings: approval summary escaping, chunked body limit, Bearer case, pending dedupe, ontology plurals, speechSynthesis guard, pattern numbering
- [x] 7. Optional PC voice loop (lazy imports, WAV-based STT test)
- [x] 8. CI on windows-latest and ubuntu-latest; Linux-only tests marked
- [x] 9. One review agent, then fix confirmed issues (review: approval text truncation fixed; lockout trade-off documented, see README)

Notes: item 7 mic and wake word are unverified on a PC; item 8 Windows runs are unverified until the workflow has run on GitHub.

Known blocked (document, do not fake): Tailscale install (needs admin), real fingerprint, microphone, API keys.
