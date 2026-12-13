import json
import time

import pytest

from hub.agent import Agent
from hub.audit import AuditLog
from hub.ontology import Ontology
from hub.policy import Action, Policy
from hub.providers import Completion, ScriptedProvider
from hub.router import Router, Stats


def test_implicit_process_cwd_is_not_treated_as_code(hub, ws, monkeypatch):
    """Server started inside the hub folder must still gate (not deny) a write."""
    from hub.app import ROOT
    monkeypatch.chdir(ROOT)
    d = hub.policy.evaluate(Action("shell_run", {"command": "mkdir X"}))
    assert d.overridable, [r.id for r in d.rules]


def test_runner_defaults_shell_to_the_workspace(hub, ws):
    hub.runner.default_cwd = str(ws)
    r = hub.runner.call("shell_run", {"command": "mkdir made_here"})
    assert r.status == "needs_approval", r.status
    assert not (ws / "made_here").exists()


def test_huge_commands_do_not_stall_the_regex_pass(hub, ws):
    t0 = time.time()
    d = hub.policy.evaluate(Action("shell_run", {"command": "git push " * 2000, "cwd": str(ws)}))
    assert d.verdict == "gate" and time.time() - t0 < 2


@pytest.mark.parametrize("doc,msg", [
    ({"rules": [{"id": "a", "regex": ["(unclosed"]}]}, "bad regex"),
    ({"rules": [{"id": "a", "tools": "shell_run"}]}, "must be a list"),
    ({"rules": [{"id": "a", "outside_workspace": "false"}]}, "true or false"),
    ({"rules": [{"regex": ["x"]}]}, "needs a text 'id'"),
    ({"rules": [{"id": "a"}], "workspace_roots": "/home/me"}, "list of strings"),
    ({"rules": "nope"}, "must be a list"),
])
def test_bad_policy_refuses_to_load(tmp_path, doc, msg):
    import yaml
    f = tmp_path / "policy.yaml"; f.write_text(yaml.safe_dump(doc))
    with pytest.raises(ValueError, match=msg):
        Policy.load(f)


class Exploding:
    tier = "claude"
    def available(self): return True
    def complete(self, messages, tools): raise RuntimeError("provider down")


def test_provider_exception_is_a_tier_failure(hub):
    gem = ScriptedProvider("gemini", [Completion(text="ok from gemini")])
    ag = Agent(Router(Stats()), {"claude": Exploding(), "gemini": gem}, hub.runner, Ontology({}), hub.audit)
    res = ag.run("please compare these and explain why")
    assert res.status == "done" and res.tier == "gemini"


def test_corrupt_state_falls_back_instead_of_crashing(tmp_path):
    from hub.passkey import PasskeyStore
    home = tmp_path / "h"; home.mkdir()
    (home / "passkey.json").write_text("garbage")
    (home / "webauthn.json").write_text("")
    s = PasskeyStore(home)
    assert s.enrolled()["pin"] is False and s.webauthn_credentials() == []
    (home / "stats.json").write_text("")
    Stats(home / "stats.json")                                 # must not raise


def test_audit_chain_survives_a_second_process_writing(tmp_path):
    a = AuditLog(tmp_path / "a.jsonl")
    a.append("server_event", n=1)
    b = AuditLog(tmp_path / "a.jsonl")                         # the CLI, a second process
    b.append("cli_event", n=2)
    a.append("server_event", n=3)                              # stale in-memory tail before the fix
    assert a.verify()[0] is True


def test_surrogates_do_not_500_the_hashes(tmp_path):
    from hub.auth import _sha
    assert len(_sha("\ud800")) == 64
    a = AuditLog(tmp_path / "a.jsonl")
    a.append("x", text="\ud800" * 300)
    assert a.verify()[0] is True
