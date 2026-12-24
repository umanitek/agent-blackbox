"""Several kept prompts of one agent instance in one v1 read (a companion app's Agents screen on the engine SDK,
DEC-298; DEC-290's kept-prompt read, many at once).

The old read is ``POST /api/agent-instances/detail`` ``{key, offset, limit}``: a page of one instance's timeline with
each prompt entry's kept ``text`` while recording is on — at most 500 entries a read (``agent_hooks.instances.store
.actions``' bound), the text as it was kept (secrets removed when kept, ``prompt_text.clean``). v1 reads a kept prompt
one entry at a time (``agents.kept_prompt``). Contracts, in the one read's order:

* ``agents.kept_prompts`` (``GET /api/v1/agents/instances/{id}/kept-prompts?entries=<id>,<id>``) answers each named
  entry that holds kept text, in the order asked, each once, as ``KeptPrompt``; an entry with no kept text, or none by
  that id, is left out;
* the caller and the person's switch refuse as for one kept prompt (an agent, ``conversation_text_off``, the owner
  key from a process nobody could place: ``not_authorized``); recording off is 404, as for one;
* ``entries`` is required, holds timeline ids only (16 hex) and at most 500 of them: else 400 naming it;
* the read is audited before any text is served (kind ``kept-prompts``, the instance and the entries served, never
  the text); a read that serves nothing writes no row.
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
WORDS = ("look at the invoices", "now the receipts", "and the bank letters")
#: The most entries one read names: the old with-text read's own bound (store.actions answers at most 500 a page).
MAX_ENTRIES = 500


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _owner(v1, *, verified=True):
    v1.caller["asker"] = v1.asker(pid=4243, program="/usr/bin/python3", signer="", agent="", read=verified)
    return {"X-Blackbox-Token": v1.bearer}


def _timeline():
    """One instance: three kept prompts with a tool call (no text) between them. Answers the four entries' ids."""
    instances, model, hooks = (load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model"),
                               load_blackbox("agent_hooks"))
    now = time.time()
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    actions = [model.Action(ts=now + n, kind="prompt", what="a prompt", text=text) for n, text in enumerate(WORDS)]
    actions.insert(1, model.Action(ts=now + 0.5, kind="pre_tool", tool="Bash", what="ls"))
    for count, action in enumerate(actions, 1):
        instances.store.append_action(KEY, action, count)
    first, call, second, third = (hooks.entry_id(KEY, action) for action in actions)
    return first, call, second, third


def _on(monkeypatch, *, recording=True, serving="on"):
    monkeypatch.setattr(load_blackbox("engine.conversation.read"), "serving", lambda: serving)
    monkeypatch.setattr(load_blackbox("agent_hooks.prompt_text"), "recording", lambda: recording)


def _read(v1, entries, **owner):
    return v1.client.get(f"/api/v1/agents/instances/{KEY}/kept-prompts?entries={entries}", headers=_owner(v1, **owner))


def _read_rows():
    home = load_blackbox("kernel.constants").blackbox_home()
    path = home / "audit.jsonl"
    rows = map(json.loads, path.read_text(encoding="utf-8").splitlines()) if path.exists() else ()
    return [row for row in rows if row.get("event") == "sdk.conversation_read"]


def test_the_named_kept_prompts_come_in_the_order_asked_after_one_audit_row(v1, monkeypatch):
    first, call, second, third = _timeline()
    _on(monkeypatch)
    answer = _read(v1, ",".join((third, call, first, "0" * 16, third)))
    assert answer.status_code == 200, answer.json()
    items = answer.json()["items"]
    assert [(item["entry"], item["text"], item["instance"]) for item in items] == [(third, WORDS[2], KEY),
                                                                                  (first, WORDS[0], KEY)]
    assert answer.headers["cache-control"] == "no-store"
    (row,) = _read_rows()
    assert (row["detail"]["kind"], row["detail"]["instance"], row["detail"]["entries"]) == ("kept-prompts", KEY,
                                                                                          f"{third},{first}")
    assert not any(words in json.dumps(row) for words in WORDS)
    assert second   # a kept prompt not named is not served


def test_recording_off_is_not_found_and_an_entry_with_no_kept_text_serves_nothing(v1, monkeypatch):
    first, call, _second, _third = _timeline()
    _on(monkeypatch, recording=False)
    assert _read(v1, first).status_code == 404   # the person stopped keeping prompt text: never served
    _on(monkeypatch)
    nothing = _read(v1, call)
    assert nothing.status_code == 200 and nothing.json()["items"] == []
    assert _read_rows() == []


def test_the_caller_and_the_switch_refuse_as_for_one_kept_prompt(v1, monkeypatch):
    first, *_rest = _timeline()
    _on(monkeypatch, serving="off")
    off = _read(v1, first)
    assert off.status_code == 403 and off.json()["error"]["code"] == "conversation_text_off"
    _on(monkeypatch)
    unverified = _read(v1, first, verified=False)
    assert unverified.status_code == 401 and unverified.json()["error"]["code"] == "not_authorized"
    as_agent(v1)
    assert v1.client.get(f"/api/v1/agents/instances/{KEY}/kept-prompts?entries={first}").status_code == 403
    assert _read_rows() == []


@pytest.mark.parametrize("entries", ["", "not-an-id", ",".join(["0" * 16] * (MAX_ENTRIES + 1))])
def test_a_missing_malformed_or_too_long_entries_list_is_refused_naming_it(v1, monkeypatch, entries):
    _timeline()
    _on(monkeypatch)
    refused = _read(v1, entries)
    assert refused.status_code == 400, refused.json()
    assert (refused.json()["error"]["code"], refused.json()["error"]["param"]) == ("invalid_request", "entries")


def test_the_old_reads_bound_of_entries_is_served(v1, monkeypatch):
    first, *_rest = _timeline()
    _on(monkeypatch)
    answer = _read(v1, ",".join([first] + ["0" * 16] * (MAX_ENTRIES - 1)))
    assert answer.status_code == 200 and [item["entry"] for item in answer.json()["items"]] == [first]


def _many_kept(count):
    """One instance with *count* kept prompts; answers their ids in order."""
    instances, model, hooks = (load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model"),
                               load_blackbox("agent_hooks"))
    now = time.time()
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    actions = [model.Action(ts=now + n, kind="prompt", what="a prompt", text=f"prompt {n}") for n in range(count)]
    for at, action in enumerate(actions, 1):
        instances.store.append_action(KEY, action, at)
    return [hooks.entry_id(KEY, action) for action in actions]


def test_the_audit_rows_of_a_full_batch_name_every_entry_served(v1, monkeypatch):
    """Review BB1: one row cut its entries at 2000 characters, so about 117 of 500 served entries were named and the
    rest read with no record (DEC-290: audited first). Every served entry is named, each in one row."""
    entries = _many_kept(MAX_ENTRIES)
    _on(monkeypatch)
    answer = _read(v1, ",".join(entries))
    assert answer.status_code == 200 and len(answer.json()["items"]) == MAX_ENTRIES
    named = [entry for row in _read_rows() for entry in row["detail"]["entries"].split(",")]
    assert sorted(named) == sorted(entries)


def test_a_batch_whose_audit_rows_can_not_all_be_written_serves_no_text(v1, monkeypatch):
    entries = _many_kept(MAX_ENTRIES)
    _on(monkeypatch)
    audit, written = load_blackbox("audit"), []
    real = audit.record_strict
    monkeypatch.setattr(audit, "record_strict", lambda *a, **k: bool(written.append(1)) or (len(written) < 2 and real(*a, **k)))
    answer = _read(v1, ",".join(entries))
    assert answer.status_code == 503, answer.json()
    assert "prompt 0" not in answer.text
