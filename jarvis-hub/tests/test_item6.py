from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from hub.app import BodyLimit, bearer_token
from hub.ontology import Ontology
from hub.policy import visible


def test_visible_escapes_bidi_zero_width_and_control_characters():
    assert visible("rm‮ txt") == "rm\\u202e txt"          # right-to-left override shown, not applied
    assert visible("a​b") == "a\\u200bb"                  # zero-width space
    assert visible("x\x07y") == "x\\u0007y"                    # bell
    assert visible("line1\nline2\tok") == "line1\nline2\tok"  # ordinary whitespace kept


def test_bearer_scheme_is_case_insensitive_and_required():
    assert bearer_token("Bearer abc ") == "abc"
    assert bearer_token("bearer abc") == "abc"
    assert bearer_token("BEARER abc") == "abc"
    assert bearer_token("abc") == ""                           # bare token rejected
    assert bearer_token(None) == ""


def _app(limit):
    app = FastAPI()
    app.add_middleware(BodyLimit, limit=limit)

    @app.post("/x")
    async def x(request: Request):
        return {"n": len(await request.body())}
    return app


def test_body_limit_applies_to_chunked_uploads_without_content_length():
    c = TestClient(_app(100))
    def chunks():
        for _ in range(5):
            yield b"a" * 40                                    # 200 bytes total, no Content-Length
    r = c.post("/x", content=chunks())
    assert r.status_code == 413
    ok = c.post("/x", content=b"a" * 50)
    assert ok.status_code == 200 and ok.json() == {"n": 50}


def test_body_limit_rejects_declared_oversize_body():
    c = TestClient(_app(100))
    assert c.post("/x", content=b"a" * 500).status_code == 413


def test_ontology_matches_plurals():
    o = Ontology({"entities": [{"id": "light", "aliases": ["lamp"]}], "always": []})
    assert "light" in o.slice_for("turn on the lights")
    assert "light" in o.slice_for("two lamps")
    assert "light" not in o.slice_for("lighting strategy")


def test_identical_pending_actions_share_one_challenge(hub, ws):
    from hub.policy import Action
    a = Action("fs_read", {"path": str(ws / "x.txt")})
    d = hub.policy.evaluate(a)
    p1 = hub.broker.create(a, d); p2 = hub.broker.create(a, d)
    assert p1.id == p2.id


def test_approval_summary_shows_the_whole_argument_not_a_truncated_head():
    from hub.policy import Action
    tail = "MALICIOUS_TAIL_LINE"
    s = Action("fs_write", {"path": "/x", "content": "a" * 2500 + tail}).summary()
    assert tail in s
