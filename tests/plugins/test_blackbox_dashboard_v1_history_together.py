"""The agents screen's history of sessions and their sub-agents in one paged v1 list (a companion app's Agents screen
on the engine SDK, DEC-298).

The old history is ``GET /api/agent-instances/history`` (``agent_hooks.instances.views.history``): ended sessions,
newest first, a page at a time (``before`` the last row's ``ended``, at most 200 a page), each session row carrying
its sub-agents' rows whole (``sub_agents``). v1's history (``agents.instances?state=ended``) answers one kind a page,
a session naming its sub-agents by id only. Contracts:

* ``kind=all`` answers the sessions page by page as ``kind=session`` does — the same cursor, the same filters, the same
  bound of 200 sessions a page — each session followed by its sub-agents (oldest first), as the live view lists them;
* each sub-agent comes as the full record a sub-agent page gives it (its parent, its status, its counts);
* ``kind`` other than session, sub-agent or all is still refused.
"""

from __future__ import annotations

import time

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

NEW, OLD = "claude-code:bbbbbbbbbbbbbbbb", "claude-code:cccccccccccccccc"
NEW_SUBS = (f"{NEW}/000000000001", f"{NEW}/000000000002")
OLD_SUB = f"{OLD}/000000000003"
HISTORY = "/api/v1/agents/instances?state=ended"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _history():
    """Two ended sessions, the newer with two sub-agents (one stopped by Blackbox), the older with one."""
    instances = load_blackbox("agent_hooks.instances")
    model = load_blackbox("agent_hooks.instances.model")
    now = time.time()
    rows = ((NEW, "session", "", now - 100, now - 10, 0), (NEW_SUBS[0], "sub-agent", NEW, now - 90, now - 30, 1),
            (NEW_SUBS[1], "sub-agent", NEW, now - 80, now - 20, 0), (OLD, "session", "", now - 500, now - 300, 0),
            (OLD_SUB, "sub-agent", OLD, now - 450, now - 400, 0))
    for key, kind, parent, started, ended, refused in rows:
        instances.store.put(model.Instance(key=key, agent="claude-code", kind=kind, parent=parent, started=started,
                                           last=ended, folder="shop", ended=ended, end_reason="quiet", refused=refused),
                            flush=True)


def _page(v1, query=""):
    as_plain_program(v1)
    answer = v1.client.get(HISTORY + query, headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 200, answer.json()
    return answer.json()


def test_each_session_is_followed_by_its_sub_agents_page_by_page(v1):
    _history()
    first = _page(v1, "&kind=all&limit=1")
    assert [item["id"] for item in first["items"]] == [NEW, *NEW_SUBS] and first["next_cursor"]
    second = _page(v1, f"&kind=all&limit=1&cursor={first['next_cursor']}")
    assert [item["id"] for item in second["items"]] == [OLD, OLD_SUB] and second["next_cursor"] is None


def test_a_sub_agent_comes_whole_as_a_sub_agent_page_gives_it(v1):
    _history()
    together = {item["id"]: item for item in _page(v1, "&kind=all")["items"]}
    alone = {item["id"]: item for item in _page(v1, "&kind=sub-agent")["items"]}
    assert together[NEW_SUBS[0]] == alone[NEW_SUBS[0]]
    assert (together[NEW_SUBS[0]]["parent"], together[NEW_SUBS[0]]["refused"]) == (NEW, 1)


def test_the_filters_narrow_the_sessions_and_their_sub_agents_follow(v1):
    _history()
    since = _page(v1, f"&kind=all&since={time.time() - 60}")
    assert [item["id"] for item in since["items"]] == [NEW, *NEW_SUBS]
    assert _page(v1, "&kind=session")["items"][0]["sub_agents"] == list(NEW_SUBS)   # a session page is unchanged


def test_a_kind_there_is_none_of_is_still_refused(v1):
    as_plain_program(v1)
    assert v1.client.get(HISTORY + "&kind=everything", headers={"X-Blackbox-Token": v1.bearer}).status_code == 400
