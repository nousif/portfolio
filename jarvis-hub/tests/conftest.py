import os

import pytest

from hub.app import ROOT, build_hub
from hub.policy import Policy

os.environ.setdefault("JARVIS_HOSTS", "testserver,localhost,127.0.0.1")


@pytest.fixture
def ws(tmp_path):
    d = tmp_path / "workspace"
    d.mkdir()
    return d


@pytest.fixture
def hub(tmp_path, ws, monkeypatch):
    monkeypatch.setenv("JARVIS_RP_ID", "localhost")
    monkeypatch.setenv("JARVIS_ORIGIN", "http://localhost:8787")
    h = build_hub(home=tmp_path / "home", providers={})
    old = h.policy
    # same rules as policy.yaml, but the workspace is the test folder
    h.policy = Policy(old.rules, [str(ws)], [str(h.home)], [str(ROOT), str(ROOT.parent / ".git")],
                      list(old.shell_safe), old.private_paths, old.source_sha)
    h.runner.policy = h.policy
    h.passkeys.set_pin("482913")
    h.passkeys.set_pattern([0, 1, 2, 5, 8])
    return h
