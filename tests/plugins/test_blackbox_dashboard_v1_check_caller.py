"""``POST /api/v1/check`` judges a call for a caller that is not this agent's hook exactly as ``/api/guard/verdict`` does
(the review's High: v1 skipped what the old route got in the security review V1/V2/V3). Contracts, for every caller:

* it only judges (``act=False``): no git-settings snapshot is taken or taken back for a repository a body names —
  v1 has no after-call route that could pair with one;
* a caller without the owner key is judged in ITS OWN process's folder, narrowed to the body's folder only inside it
  (``kernel.path_spelling.narrowed_folder``); the owner (its key) keeps the folder it names;
* a tool name longer than the cap keeps its two ends;
* both routes call one function for it (``guard.caller_verdict``).
"""

from __future__ import annotations

import os

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

EMPTY = {"findings": [], "blocked": [], "decision": "", "message": "", "notes": []}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


@pytest.fixture()
def judged(monkeypatch):
    calls: list[dict] = []
    guard = load_blackbox("guard")
    monkeypatch.setattr(guard, "tool_call_verdict", lambda **kwargs: calls.append(kwargs) or dict(EMPTY))
    return calls


def _from(v1, folder, agent=""):
    v1.caller["asker"] = v1.asker(pid=4243, program="/usr/bin/python3", signer="", agent=agent, read=True, cwd=str(folder))


@pytest.mark.parametrize("agent", ["", "codex"], ids=["no-key", "agent"])
def test_a_caller_without_the_key_is_judged_only_and_in_its_own_folder(v1, judged, tmp_path, agent):
    own = tmp_path / "own"
    (own / "inner").mkdir(parents=True)
    _from(v1, own, agent)
    for asked, expected in (("/etc", own), (str(own / "inner"), own / "inner"), ("", own)):
        assert v1.client.post("/api/v1/check", json={"tool": "bash", "args": {"command": "ls"}, "cwd": asked}).status_code == 200
        assert judged[-1].get("act") is False, judged[-1]
        assert judged[-1]["cwd"] == os.path.realpath(expected), (asked, judged[-1])


def test_the_owner_is_judged_only_in_the_folder_it_names(v1, judged, tmp_path):
    _from(v1, tmp_path)
    asked = tmp_path / "repo"
    asked.mkdir()
    v1.client.post("/api/v1/check", headers={"X-Blackbox-Token": v1.bearer}, json={"tool": "bash", "cwd": str(asked)})
    assert judged[-1].get("act") is False and judged[-1]["cwd"] == str(asked), judged[-1]


def test_a_long_tool_name_keeps_its_two_ends(v1, judged, tmp_path):
    _from(v1, tmp_path)
    name = "a" * 300 + "z"
    v1.client.post("/api/v1/check", json={"tool": name, "args": {}})
    kept = judged[-1]["tool_name"]
    guard = load_blackbox("guard")
    assert len(kept) <= guard.MAX_TOOL_NAME_CHARS and kept.startswith("a") and kept.endswith("z")


def test_both_routes_judge_one_way(v1, judged, tmp_path, monkeypatch):
    own = tmp_path / "own"
    own.mkdir()
    _from(v1, own)
    # the old route reads its caller through the session gate (the v1 fixture fakes only v1's lookup)
    monkeypatch.setattr(load_blackbox("dashboard.session_gate"), "asker_of", lambda _request: v1.caller["asker"])
    body = {"args": {"command": "ls"}, "cwd": "/etc"}
    v1.client.post("/api/v1/check", json={"tool": "bash", **body})
    v1.client.post("/api/guard/verdict", json={"tool_name": "bash", **body})
    new, old = judged[-2], judged[-1]
    assert (new.get("act"), new["cwd"], new["tool_name"]) == (old["act"], old["cwd"], old["tool_name"]), (new, old)
