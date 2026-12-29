"""A prompt the person chose to keep, read through v1 (DEC-290 kind B, design §16.6; privacy review R1), on the real app and
the real instance store. Contracts, in the read's order:

* an agent is refused; the owner key from a process whose ancestry could not be read is no credential (``not_authorized``);
* the person's switch decides as for a finding's conversation: ``off`` is ``conversation_text_off``;
* the entry is named by its timeline id (``agent_hooks.entry_id``, as v1's timeline gives it), never a place;
* it is served only while prompt-text recording is on (the switch never serves what the person stopped keeping):
  recording off, an entry with no kept text, or an unknown entry is 404;
* every read is audited before the text is served (kind ``kept-prompt``, the instance and entry, never the text).
"""

from __future__ import annotations

import json
import os
import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1

pytestmark = pytest.mark.browser_pairing   # an owner program, told apart from the page by the real check
KEY = "claude-code:aaaaaaaaaaaaaaaa"
KEPT = "please look at the invoices in ~/Documents/Taxes"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1, *, verified=True):
    v1.caller["asker"] = v1.asker(pid=4243, program="/usr/bin/python3", signer="", agent="", read=verified)
    return {"X-Blackbox-Token": v1.bearer}


def _timeline():
    """One instance: a kept prompt, then a tool call (no text). Answers both entries' ids."""
    instances, model, hooks = (load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model"),
                               load_blackbox("agent_hooks"))
    now = time.time()
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    prompt = model.Action(ts=now, kind="prompt", what="a prompt", text=KEPT)
    call = model.Action(ts=now + 1, kind="pre_tool", tool="Bash", what="ls")
    for count, action in enumerate((prompt, call), 1):
        instances.store.append_action(KEY, action, count)
    return hooks.entry_id(KEY, prompt), hooks.entry_id(KEY, call)


def _on(monkeypatch, *, recording=True):
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "serving", lambda: "on")
    monkeypatch.setattr(load_blackbox("agent_hooks.prompt_text"), "recording", lambda: recording)


def _read(v1, entry, **owner):
    return v1.client.get(f"/api/v1/agents/instances/{KEY}/prompts?entry={entry}", headers=_owner(v1, **owner))


def _read_rows():
    home = load_blackbox("kernel.constants").blackbox_home()
    path = home / "audit.jsonl"
    rows = map(json.loads, path.read_text(encoding="utf-8").splitlines()) if path.exists() else ()
    return [row for row in rows if row.get("event") == "sdk.conversation_read"]


def test_the_kept_prompt_is_read_by_its_entry_id_after_its_audit_row(v1, monkeypatch):
    prompt, _call = _timeline()
    _on(monkeypatch)
    answer = _read(v1, prompt)
    assert answer.status_code == 200 and answer.json()["text"] == KEPT and answer.json()["entry"] == prompt
    assert answer.headers["cache-control"] == "no-store"
    (row,) = _read_rows()
    assert (row["detail"]["kind"], row["detail"]["instance"], row["detail"]["entry"]) == ("kept-prompt", KEY, prompt)
    assert KEPT not in json.dumps(row)


def test_recording_off_an_entry_with_no_text_or_an_unknown_entry_is_not_found(v1, monkeypatch):
    prompt, call = _timeline()
    _on(monkeypatch, recording=False)
    assert _read(v1, prompt).status_code == 404   # the person stopped keeping prompt text: never served
    _on(monkeypatch)
    assert _read(v1, call).status_code == 404 and _read(v1, "0" * 16).status_code == 404
    assert _read_rows() == []


def test_the_switch_and_the_caller_refuse_as_for_a_findings_conversation(v1, monkeypatch):
    prompt, _call = _timeline()
    monkeypatch.setattr(load_blackbox("agent_hooks.prompt_text"), "recording", lambda: True)
    off = _read(v1, prompt)
    assert off.status_code == 403 and off.json()["error"]["code"] == "conversation_text_off"
    _on(monkeypatch)
    unverified = _read(v1, prompt, verified=False)
    assert unverified.status_code == 401 and unverified.json()["error"]["code"] == "not_authorized"
    as_agent(v1)
    assert v1.client.get(f"/api/v1/agents/instances/{KEY}/prompts?entry={prompt}").status_code == 403
    assert _read_rows() == []


def test_a_prompt_kept_longer_than_the_history_keeps_is_never_served(v1, monkeypatch):
    """The engine owner's review (a): the hourly expiry may not have run yet, so the read itself holds the retention — an entry
    older than ``agent_activity.history_days`` is 404 while recording is on."""
    instances, model, hooks = (load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model"),
                               load_blackbox("agent_hooks"))
    now = time.time()
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    old = model.Action(ts=now - 2 * 86400, kind="prompt", what="a prompt", text=KEPT)
    instances.store.append_action(KEY, old, 1)
    _on(monkeypatch)
    prompt_text = load_blackbox("agent_hooks.prompt_text")
    monkeypatch.setattr(prompt_text, "agent_activity", lambda: type("A", (), {"history_days": 1})())
    assert _read(v1, hooks.entry_id(KEY, old)).status_code == 404


def test_an_unreadable_line_never_hides_the_kept_prompt_behind_it(v1, monkeypatch):
    """The engine owner's review (b): the store skips a line it can not read, so a full page of the timeline comes back short
    while more follow; the read never takes a short page for the end. A first page of 500 lines, one unreadable,
    then the kept prompt."""
    instances, model, hooks = (load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model"),
                               load_blackbox("agent_hooks"))
    now = time.time() - 600
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    for n in range(499):
        instances.store.append_action(KEY, model.Action(ts=now + n * 0.01, kind="pre_tool", tool="Bash", what=f"step {n}"),
                                      n + 1)
    with open(instances.store._actions_path(KEY), "a", encoding="utf-8") as log:
        log.write("not a json line\n")
    prompt = model.Action(ts=now + 10, kind="prompt", what="a prompt", text=KEPT)
    instances.store.append_action(KEY, prompt, 501)
    _on(monkeypatch)
    answer = _read(v1, hooks.entry_id(KEY, prompt))
    assert answer.status_code == 200 and answer.json()["text"] == KEPT
