"""An agent instance's timeline entries each have ONE id (the engine owner's review for DEC-290's kept prompts):
``agent_hooks.entry_id(instance key, action)``, a short sha256 of the instance key, the entry's time and its kind.
Contracts:

* the same entry always has the same id; another instance, time, kind, tool or summary has another — two kernel
  refusals of one sweep (the same time and kind) never share one (the engine owner's nit);
* it is never the entry's place: read on the first page or the second, an entry keeps its id;
* v1's timeline (``AgentAction.entry_id``) carries exactly that id, so a kept-prompt read can name the entry.
"""

from __future__ import annotations

import os
import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

KEY = "claude-code:aaaaaaaaaaaaaaaa"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def test_an_entry_has_one_id_and_another_entry_another():
    hooks, model = load_blackbox("agent_hooks"), load_blackbox("agent_hooks.instances.model")
    one = model.Action(ts=1766400000.25, kind="kernel_refusal", tool="open", what="~/.ssh/id_ed25519")
    row = {"ts": 1766400000.25, "kind": "kernel_refusal", "tool": "open", "what": "~/.ssh/id_ed25519", "verdict": "block"}
    assert hooks.entry_id(KEY, one) == hooks.entry_id(KEY, row)   # the record or its row: one id
    others = {hooks.entry_id("claude-code:bbbbbbbbbbbbbbbb", one),
              hooks.entry_id(KEY, model.Action(ts=1766400000.5, kind="kernel_refusal", tool="open", what="~/.ssh/id_ed25519")),
              hooks.entry_id(KEY, model.Action(ts=1766400000.25, kind="pre_tool", tool="open", what="~/.ssh/id_ed25519")),
              hooks.entry_id(KEY, model.Action(ts=1766400000.25, kind="kernel_refusal", tool="connect", what="~/.ssh/id_ed25519")),
              hooks.entry_id(KEY, model.Action(ts=1766400000.25, kind="kernel_refusal", tool="open", what="~/.aws/credentials"))}
    assert hooks.entry_id(KEY, one) not in others and len(others) == 5   # one sweep's two refusals: two ids
    assert len(hooks.entry_id(KEY, one)) == 16


def test_v1s_timeline_carries_each_entrys_id_whatever_page_it_is_read_on(v1):
    instances, model, hooks = (load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model"),
                               load_blackbox("agent_hooks"))
    now = time.time()
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    for n in range(4):
        instances.store.append_action(KEY, model.Action(ts=now + n, kind="pre_tool", tool="Bash", what=f"step {n}"), n + 1)
    as_plain_program(v1)
    headers = {"X-Blackbox-Token": v1.bearer}
    whole = v1.client.get(f"/api/v1/agents/instances/{KEY}/actions?limit=4", headers=headers).json()["items"]
    assert [item["entry_id"] for item in whole] == [
        hooks.entry_id(KEY, {"ts": now + n, "kind": "pre_tool", "tool": "Bash", "what": f"step {n}"}) for n in range(4)]
    second_page = v1.client.get(f"/api/v1/agents/instances/{KEY}/actions?limit=2&cursor=2", headers=headers).json()["items"]
    assert [item["entry_id"] for item in second_page] == [item["entry_id"] for item in whole[2:]]
