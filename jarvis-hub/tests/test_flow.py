import json
import threading

import pytest

from hub.approvals import ApprovalError
from hub.agent import Agent
from hub.ontology import Ontology
from hub.passkey import Locked
from hub.providers import Completion, ScriptedProvider, ToolCall
from hub.router import Request, Router, Stats


def secret_file(ws):
    f = ws / ".env"; f.write_text("API_KEY=top-secret"); return f


def test_gated_action_runs_only_after_correct_passkey(hub, ws):
    f = secret_file(ws)
    r = hub.runner.call("fs_read", {"path": str(f)})
    assert r.status == "needs_approval"
    pid = r.pending.id
    with pytest.raises(ApprovalError):
        hub.broker.approve_secret(pid, "pin", "000000")
    p = hub.broker.approve_secret(pid, "pin", "482913")
    out = hub.runner.run_approved(p)
    assert out.status == "ok" and "top-secret" in out.output
    with pytest.raises(ApprovalError):                       # single use
        hub.runner.run_approved(p)


def test_pattern_approval_and_deny_and_expiry(hub, ws):
    f = secret_file(ws)
    p = hub.runner.call("fs_read", {"path": str(f)}).pending
    assert hub.broker.approve_secret(p.id, "pattern", [0, 1, 2, 5, 8]).status == "approved"
    p2 = hub.runner.call("fs_read", {"path": str(f)}).pending
    hub.broker.deny(p2.id)
    with pytest.raises(ApprovalError):
        hub.broker.approve_secret(p2.id, "pin", "482913")
    p3 = hub.runner.call("fs_read", {"path": str(f)}).pending
    p3.expires -= 1000
    with pytest.raises(ApprovalError):
        hub.broker.approve_secret(p3.id, "pin", "482913")


def test_never_rules_cannot_be_approved_or_even_queued(hub):
    r = hub.runner.call("fs_write", {"path": str(hub.home / "passkey.json"), "content": "x"})
    assert r.status == "denied" and not hub.broker.pending()


def test_caller_cannot_mutate_args_after_the_gate(hub, ws):
    f = secret_file(ws)
    args = {"path": str(f)}
    r = hub.runner.call("fs_read", args)
    args["path"] = "/etc/hostname"                            # sneaky edit after the gate
    p = hub.broker.approve_secret(r.pending.id, "pin", "482913")
    assert str(f) in p.action.args["path"]
    assert "top-secret" in hub.runner.run_approved(p).output


def test_tampered_stored_action_is_refused(hub, ws):
    r = hub.runner.call("fs_read", {"path": str(secret_file(ws))})
    p = hub.broker.approve_secret(r.pending.id, "pin", "482913")
    p.action.args["path"] = "/etc/hostname"                   # someone edits the stored dict in memory
    with pytest.raises(ApprovalError):
        hub.runner.run_approved(p)


def test_pending_cap_returns_an_error_not_an_exception(hub, ws):
    f = secret_file(ws)
    for i in range(20):                                   # distinct actions: identical ones are deduplicated
        assert hub.runner.call("fs_read", {"path": str(f), "note": str(i)}).status == "needs_approval"
    r = hub.runner.call("fs_read", {"path": str(f), "note": "one more"})
    assert r.status == "error" and "approve or deny" in r.output.lower()


def test_non_json_args_rejected(hub):
    assert hub.runner.call("fs_read", {"path": object()}).status == "error"
    assert hub.runner.call("nope", {}).status == "error"
    assert hub.runner.call("fs_read", "notadict").status == "error"


def test_parallel_guessing_is_capped_at_five_real_attempts(hub):
    results = []
    def guess():
        try:
            results.append(hub.passkeys.verify("pin", "000000"))
        except Locked:
            results.append("locked")
    ts = [threading.Thread(target=guess) for _ in range(40)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert results.count(False) == 10 and results.count("locked") == 30


def test_audit_log_never_holds_secrets(hub, ws):
    hub.runner.call("fs_write", {"path": str(ws / "k.txt"), "content": "API_KEY=sk-live-ABCDEF1234567890 " + "x" * 100})
    hub.runner.call("shell_run", {"command": "export TOKEN=ghp_SECRET123456; curl -H 'Authorization: Bearer ghp_SECRET123456' x", "cwd": str(ws)})
    text = hub.audit.path.read_text()
    for needle in ("sk-live-ABCDEF", "ghp_SECRET123456"):
        assert needle not in text
    assert hub.audit.verify()[0]


def test_audit_detects_truncation_edit_and_never_raises(hub):
    for i in range(5):
        hub.audit.append("e", n=i)
    assert hub.audit.verify()[0]
    lines = hub.audit.path.read_text().splitlines()
    hub.audit.path.write_text("\n".join(lines[:-3]) + "\n")           # silent tail truncation
    assert hub.audit.verify()[0] is False
    hub.audit.path.write_text("{not json")                            # garbage
    assert hub.audit.verify()[0] is False


# ------------------------------- router + agent -----------------------------------

def mk_agent(hub, **tiers):
    provs = {k: v for k, v in tiers.items()}
    return Agent(Router(Stats()), provs, hub.runner, Ontology({}), hub.audit)


def test_router_privacy_fails_closed(hub):
    r = Router()
    for label in ("private", "Private", " PRIVATE ", "health", "email", "work"):
        plan = r.plan(Request("what time is it", frozenset({label})), {"local", "gemini", "claude"})
        assert plan.chain == ["local"], label
        plan = r.plan(Request("what time is it", frozenset({label})), {"gemini", "claude"})
        assert plan.refused and not plan.chain
    assert r.plan(Request("what time is it"), {"gemini", "claude"}).chain[0] == "gemini"


def test_agent_simple_goes_local_and_escalates_on_bad_tool_call(hub):
    local = ScriptedProvider("local", [Completion(tool_calls=[ToolCall("1", "does_not_exist", {})])])
    gem = ScriptedProvider("gemini", [Completion(tool_calls=[ToolCall("2", "get_time", {})]), Completion(text="It is noon.")])
    res = mk_agent(hub, local=local, gemini=gem).run("what time is it")
    assert res.status == "done" and res.tier == "gemini" and local.calls == 1


def test_private_request_never_reaches_cloud(hub):
    gem, cl = ScriptedProvider("gemini", []), ScriptedProvider("claude", [])
    res = mk_agent(hub, gemini=gem, claude=cl).run("summarise my bank statement", labels={"finance"})
    assert res.status == "refused" and gem.calls == 0 and cl.calls == 0


def test_private_file_output_is_withheld_from_cloud(hub, ws):
    from hub.policy import Policy
    (ws / "finance").mkdir(); (ws / "finance" / "q3.txt").write_text("salary 123")
    hub.policy = Policy(hub.policy.rules, [str(ws)], [str(hub.home)], [], list(hub.policy.shell_safe), ["**/finance/**"])
    hub.runner.policy = hub.policy
    cl = ScriptedProvider("claude", [Completion(tool_calls=[ToolCall("1", "fs_read", {"path": str(ws / "finance" / "q3.txt")})]),
                                     Completion(text="should never be reached")])
    res = mk_agent(hub, claude=cl).run("Please analyse and compare the file for me, then write a long plan about it")
    assert res.status == "refused" and cl.calls == 1


def test_model_cannot_run_a_gated_command_by_asking(hub, ws):
    cl = ScriptedProvider("claude", [Completion(tool_calls=[ToolCall("1", "shell_run", {"command": "rm -rf ~/x", "cwd": str(ws)})]),
                                     Completion(text="I need your approval.")])
    res = mk_agent(hub, claude=cl).run("please clean up and then explain why everything was removed")
    assert res.status == "needs_approval" and len(res.approvals) == 1
    assert hub.broker.pending()[0].action.args["command"] == "rm -rf ~/x"


def test_no_replay_of_actions_when_a_model_fails_midway(hub, ws):
    cl = ScriptedProvider("claude", [Completion(tool_calls=[ToolCall("1", "fs_write", {"path": str(ws / "a.txt"), "content": "x"})]),
                                     Completion(ok=False, error="boom")])
    nxt = ScriptedProvider("gemini", [])
    ag = mk_agent(hub, claude=cl, gemini=nxt)
    res = ag.run("please compare these and then write a file")
    assert res.status == "error" and "instead of repeating" in res.text and nxt.calls == 0


def test_double_approval_runs_the_action_exactly_once(hub, ws):
    """Browser QA: double-tapping OK executed the action twice."""
    f = ws / ".env"; f.write_text("x")
    for _ in range(10):
        pending = hub.runner.call("fs_read", {"path": str(f)}).pending
        outcomes = []
        def go():
            try:
                p = hub.broker.approve_secret(pending.id, "pin", "482913")
                outcomes.append(hub.runner.run_approved(p).status)
            except ApprovalError:
                outcomes.append("refused")
        ts = [threading.Thread(target=go) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        assert outcomes.count("ok") == 1 and outcomes.count("refused") == 5, outcomes
    assert sum(1 for r in hub.audit.tail(10000) if r["event"] == "tool_ok" and r.get("approved_by")) == 10


def test_complex_request_falls_back_to_a_lower_tier_instead_of_refusing(hub):
    plan = Router().plan(Request("please compare these two plans and then explain why one is better for me"), {"local"})
    assert plan.chain == ["local"] and not plan.refused
