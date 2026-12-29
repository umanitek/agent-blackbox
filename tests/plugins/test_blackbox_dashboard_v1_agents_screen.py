"""What the agents screen reads of an instance, and its history, through v1 (engine SDK M2, design §17; DEC-298).

The screen moves onto v1 only whole (DEC-298); a call-by-call map of what it reads found v1 short of it. Contracts:
- an instance carries its ``type`` (a sub-agent's type, an agent's --agent name), its ``prompts`` count and its
  latest timeline entry as a record (``latest_action``: when, kind, tool, what, verdict, entry_id) — never a
  prompt's text;
- the owner reads its working folder (``cwd``) and its config home (``profile``), as the person's own screen shows
  them; an agent never does (decided: owner-only);
- the history filters by ``kind`` (a session, or a sub-agent), and ``agents.history_facets`` gives the agents and
  projects a history view offers (owner only);
- a sub-agent's id holds a ``/`` (``<agent>:<16 hex>/<12 hex>``): the one-instance read and its timeline answer it,
  sent encoded as the SDKs send it (``%2F``).
Red on 8a02019ce9.
"""

from __future__ import annotations

import os
import time
from urllib.parse import quote

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

A, SUB, ENDED_SUB = "claude-code:aaaaaaaaaaaaaaaa", "claude-code:aaaaaaaaaaaaaaaa/0123456789ab", "codex:cccccccccccccccc/0123456789ab"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _instances(v1):
    """A live claude-code session (the asking process's parent) with a latest action and a sub-agent that ran with
    another config home, and an ended codex sub-agent in another project."""
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    now = time.time()
    latest = model.Action(now - 5, "pre_tool", "Bash", "ls -la", "allow")
    instances.store.put(model.Instance(key=A, agent="claude-code", kind="session", started=now, last=now, pid=os.getppid(),
                                       type="reviewer", folder="project-a",
                                       cwd="/Users/me/project-a", prompts=3, last_action=latest), flush=True)
    instances.store.put(model.Instance(key=SUB, agent="claude-code", kind="sub-agent", parent=A, started=now, last=now,
                                       type="Explore", folder="project-a", cwd="/Users/me/project-a",
                                       profile="/Users/me/.claude-work"), flush=True)
    instances.store.put(model.Instance(key=ENDED_SUB, agent="codex", kind="sub-agent", parent="codex:cccccccccccccccc",
                                       started=now - 300, last=now - 200, ended=now - 200, end_reason="quiet",
                                       folder="project-b"), flush=True)
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)


def _owner(v1, path):
    as_plain_program(v1)
    return v1.client.get(path, headers={"X-Blackbox-Token": v1.bearer})


def test_an_instance_carries_its_type_prompt_count_and_latest_action_as_a_record(v1):
    _instances(v1)
    first = _owner(v1, "/api/v1/agents/instances").json()["items"][0]
    assert (first["id"], first["type"], first["prompts"]) == (A, "reviewer", 3)
    latest = first["latest_action"]
    assert (latest["kind"], latest["tool"], latest["what"], latest["verdict"]) == ("pre_tool", "Bash", "ls -la", "allow")
    assert latest["at"] > 0 and len(latest["entry_id"]) == 16 and "text" not in latest


def test_the_owner_reads_the_working_folder_and_config_home_and_an_agent_never(v1):
    _instances(v1)
    sub = _owner(v1, "/api/v1/agents/instances").json()["items"][1]
    assert (sub["id"], sub["cwd"], sub["profile"]) == (SUB, "/Users/me/project-a", "/Users/me/.claude-work")
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    own = v1.client.get(f"/api/v1/agents/instances/{quote(SUB, safe='')}")   # the sub-agent its own session started
    assert own.status_code == 200 and (own.json()["id"], own.json()["cwd"], own.json()["profile"]) == (SUB, "", "")


def test_the_history_filters_by_kind_and_offers_its_facets(v1):
    _instances(v1)
    subs = _owner(v1, "/api/v1/agents/instances?state=ended&kind=sub-agent").json()["items"]
    assert [item["id"] for item in subs] == [ENDED_SUB]
    assert _owner(v1, "/api/v1/agents/instances?state=ended&kind=bogus").status_code == 400
    facets = _owner(v1, "/api/v1/agents/history/facets?kind=sub-agent").json()
    assert facets["agents"] == [{"id": "codex", "name": "Codex"}] and facets["projects"] == ["project-b"]


def test_a_sub_agent_id_with_a_slash_answers_as_the_sdks_send_it(v1):
    _instances(v1)
    encoded = quote(SUB, safe="")
    one = _owner(v1, f"/api/v1/agents/instances/{encoded}")
    assert one.status_code == 200 and one.json()["id"] == SUB
    assert _owner(v1, f"/api/v1/agents/instances/{encoded}/actions").status_code == 200
