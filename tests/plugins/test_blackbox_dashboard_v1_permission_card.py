"""The sandbox permissions card on v1 (engine SDK A2 F2, design §19; DEC-298, DEC-302), on the real dashboard app with
File Shield's real endpoints, the real approvals judge and the real store. Contracts:

* every card route is the OWNER's: an agent is refused each one;
* the catalogue carries EVERYTHING the card (and the security page, through the card's read) draws — each list, entry
  for entry, as File Shield's own ``permissions`` view gives it with the same context: the card moves whole;
* ``restart_needed`` comes from the agent tracker's sandboxed runs (never empty for want of them), each with its pid;
* a scope File Shield refuses (an unknown agent) keeps its words;
* removing a block rule and accepting an open place wait for the person (428) and apply once after the confirmation;
  each applied change answers the card;
* stopping an agent for its restart waits for the person, then stops exactly that run;
* (F2b) an ask carries the answers File Shield offers (its keep-blocked as ``deny``), the one to suggest and the
  project a lasting allow may be kept to; the held-back lines are the owner's, in the shield's words; a lasting allow
  kept to the project waits for the person, then reaches the shield with ``project``; deny applies at once, and the
  project tick never rides on it.

``sandbox.sync`` is faked (it writes launchers and shell startup files), as are the tracker's sandboxed runs and the
stop itself (a real process). The settings writes are real (a temp home).
"""

from __future__ import annotations

import pytest

from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

CARD = "/api/v1/permissions/catalogue"
WRITES = (("/api/v1/permissions/clear", {"permission": "docker"}),
          ("/api/v1/permissions/folders/clear", {"path": "~/Secrets"}),
          ("/api/v1/permissions/open-places", {"path": "/srv/shared"}),
          ("/api/v1/permissions/open-places/clear", {"path": "/srv/shared"}),
          ("/api/v1/permissions/restart-needed/stop", {"instance": "codex:1"}))
#: Every list of File Shield's view the card or the security page draws, and the field that names each entry.
LISTS = {"permissions": "id", "rules": "permission", "folders": "path", "unread": "id", "open_places": "path",
         "not_closed": "path", "restart_needed": "instance", "always_on": "name", "always_blocked": "name",
         "never": "name", "not_controllable": "name", "scope_agents": "id"}


class _Run:
    def __init__(self, agent, instance, pid, profile):
        self.agent, self.instance, self.pid, self.profile = agent, instance, pid, profile


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    sandbox = load_blackbox("shields.files.sandbox")
    monkeypatch.setattr(sandbox, "sync", lambda *_a: {})
    # WHY: a machine that can run the agent sandbox. Where none can (a container without user namespaces, as the
    # Linux test VM), File Shield answers its "not here" view, with no restart list and no scope agents; that view
    # is the sandbox permissions API's to test, not the card's data path.
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)
    runs = [_Run("codex", "codex:1", 4242, "/x.sb#1")]
    monkeypatch.setattr(load_blackbox("agent_hooks").owners, "sandboxed_runs", lambda: list(runs))
    monkeypatch.setattr(sandbox, "stale_runs", lambda seen: [run for run in seen if run.instance == "codex:1"])
    app.stopped = []
    monkeypatch.setattr(sandbox, "stop_run", lambda run: app.stopped.append(run.instance) or True)
    return app


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _post(v1, path, body):
    return v1.client.post(path, headers=_owner(v1), json=body)


def _card(v1, query=""):
    return v1.client.get(CARD + query, headers=_owner(v1))


def _shield_view():
    """File Shield's own ``permissions`` view, read with the same sandboxed runs the engine hands in."""
    return load_blackbox("shields").card_view(runs=load_blackbox("engine.instances").sandboxed_runs)


def test_an_agent_is_refused_every_card_route(v1):
    as_agent(v1)
    assert v1.client.get(CARD).status_code == 403
    for path, body in WRITES:
        as_agent(v1)
        assert v1.client.post(path, json=body).status_code == 403, path
    assert v1.stopped == []


def test_the_catalogue_carries_every_list_the_card_draws_entry_for_entry(v1):
    load_blackbox("shields").front.call_api(   # a folder rule, so the folders list is not empty
        "file-shield", "POST", "folder-set", load_blackbox("shields").front.quiet_context(),
        {"path": "~/Secrets", "access": "none", "agent": "codex"})
    card, view = _card(v1).json(), _shield_view()
    for name, key in LISTS.items():
        assert [row[key] for row in card[name]] == [row[key] for row in view.get(name) or ()], name
    assert card["permissions"] and card["always_blocked"] and card["never"] and card["scope_agents"]
    first, shown = card["permissions"][0], view["permissions"][0]
    assert {field: first[field] for field in ("unlocks", "when_blocked", "cost", "default", "mode", "applies",
                                              "applies_line", "controllable", "set_here")} == \
        {field: shown[field] for field in ("unlocks", "when_blocked", "cost", "default", "mode", "applies",
                                           "applies_line", "controllable", "set_here")}
    assert card["folders"] == [{"path": "~/Secrets", "access": "none", "agent": "codex", "project": "",
                                "path_shown": "", "project_shown": ""}]
    assert (card["loosening_note"], card["scope_words"]) == (view["loosening_note"], view["scope"]["words"])


def test_the_agents_waiting_for_a_restart_come_from_the_tracker_with_their_pid(v1):
    (waiting,) = _card(v1).json()["restart_needed"]
    assert (waiting["instance"], waiting["agent"]) == ("codex:1", "codex") and waiting["note"]
    assert waiting["pid"] == 4242   # the tracker's process, the owner's (contract item 7, DEC-298)


def test_a_scope_file_shield_refuses_keeps_its_words(v1):
    refused = _card(v1, "?agent=not-an-agent")
    assert refused.status_code == 400 and refused.json()["error"]["code"] == "invalid_request"
    assert refused.json()["error"]["message"]
    scoped = _card(v1, "?agent=codex").json()
    assert scoped["scope_agent"] == "codex" and scoped["scope_words"]


def test_removing_a_block_rule_waits_for_the_person_then_applies_once_and_answers_the_card(v1):
    approvals = load_blackbox("approvals")
    tighter = _post(v1, "/api/v1/permissions", {"capability": "docker", "mode": "block", "agents": ["codex"]})
    assert tighter.status_code == 200
    rule = {"permission": "docker", "agent": "codex"}
    held = _post(v1, "/api/v1/permissions/clear", rule)
    assert held.status_code == 428 and held.json()["approval"]["state"] == "waiting"
    assert ("docker", "codex") in {(row["permission"], row["agent"]) for row in _card(v1).json()["rules"]}
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _post(v1, "/api/v1/permissions/clear", rule)
    assert done.status_code == 200 and "permissions" in done.json(), done.json()
    assert ("docker", "codex") not in {(row["permission"], row["agent"]) for row in done.json()["rules"]}


def test_accepting_an_open_place_waits_for_the_person_and_stopping_for_a_restart_stops_that_run(v1):
    approvals = load_blackbox("approvals")
    held = _post(v1, "/api/v1/permissions/open-places", {"path": "/srv/shared"})
    assert held.status_code == 428
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    accepted = _post(v1, "/api/v1/permissions/open-places", {"path": "/srv/shared"})
    assert accepted.status_code == 200 and [row["path"] for row in accepted.json()["open_places"]] == ["/srv/shared"]
    cleared = _post(v1, "/api/v1/permissions/open-places/clear", {"path": "/srv/shared"})
    assert cleared.status_code == 200 and cleared.json()["open_places"] == []   # closing it again: a tightening
    stop = _post(v1, "/api/v1/permissions/restart-needed/stop", {"instance": "codex:1"})
    assert stop.status_code == 428 and v1.stopped == []   # the person confirms it first
    assert approvals.STORE.approve_confirmed(stop.json()["approval"]["id"])
    assert _post(v1, "/api/v1/permissions/restart-needed/stop", {"instance": "codex:1"}).status_code == 200
    assert v1.stopped == ["codex:1"]


# -- F2b: the asks side of the card (the answers offered, the project tick, the held-back lines) --------------------


def _pending(monkeypatch):
    """One open ask and one held-back permission, as File Shield's own request store holds them: its real ``row`` and
    ``offered`` shape what the card shows."""
    requests = load_blackbox("shields.files.sandbox.permissions.requests")
    model = load_blackbox("shields.files.sandbox.permissions.model")
    asked = model.PermissionRequest(id="r-1", permission="docker", agent="codex", instance="codex:1",
                                    project="/Users/me/shop", what="build the image", digest="d", pid=4242, created=5.0)
    monkeypatch.setattr(requests, "pending", lambda *_a, **_k: [asked])
    monkeypatch.setattr(requests, "get", lambda ask_id: asked if ask_id == asked.id else None)   # what the judge reads
    monkeypatch.setattr(requests, "held_back", lambda *_a, **_k: [requests.HeldBack("codex:2", "codex", "docker", 1.0, 4)])
    return asked


def _answered(monkeypatch):
    sent = []
    monkeypatch.setattr(load_blackbox("shields"), "answer_permission", lambda body: sent.append(dict(body)) or {"ok": True})
    return sent


def test_an_ask_carries_the_answers_the_card_offers_its_default_and_its_project(v1, monkeypatch):
    asked = _pending(monkeypatch)
    answers = load_blackbox("shields.files.sandbox.permissions.answers")
    (shown,) = v1.client.get("/api/v1/asks", headers=_owner(v1)).json()["items"]
    words = {"keep-blocked": "deny"}
    assert shown["answers"] == [{"choice": words.get(each["choice"], each["choice"]), "label": each["label"]}
                                for each in answers.offered(asked)]
    assert {each["choice"] for each in shown["answers"]} == {"once", "agent", "all", "deny"}
    row = answers.row(asked)
    assert (shown["default"], shown["project_choice"]) == (words.get(row["default"], row["default"]), row["project_choice"])


def test_the_held_back_lines_are_the_owners_with_the_shields_words(v1, monkeypatch):
    _pending(monkeypatch)
    (line,) = v1.client.get("/api/v1/asks/held-back", headers=_owner(v1)).json()["items"]
    cooldown = load_blackbox("shields.files.sandbox.permissions.requests").COOLDOWN_SECONDS
    assert (line["agent"], line["instance"], line["capability"], line["asked"], line["until"]) == \
        ("codex", "codex:2", "docker", 4, 1.0 + cooldown)
    assert line["text"].startswith("Codex asked for 4")
    as_agent(v1)
    assert v1.client.get("/api/v1/asks/held-back").status_code == 403


def test_a_lasting_allow_kept_to_the_project_waits_then_reaches_the_shield_with_its_project(v1, monkeypatch):
    _pending(monkeypatch)
    sent, approvals = _answered(monkeypatch), load_blackbox("approvals")
    body = {"answer": "agent", "project": True}
    held = _post(v1, "/api/v1/asks/r-1/answer", body)
    assert held.status_code == 428 and sent == []
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _post(v1, "/api/v1/asks/r-1/answer", body).status_code == 200
    assert sent == [{"id": "r-1", "choice": "agent", "project": True}]


def test_every_agent_without_the_project_tick_names_no_project_and_deny_applies_at_once(v1, monkeypatch):
    _pending(monkeypatch)
    sent, approvals = _answered(monkeypatch), load_blackbox("approvals")
    denied = _post(v1, "/api/v1/asks/r-1/answer", {"answer": "deny", "project": True})
    assert denied.status_code == 200 and denied.json()["state"] == "denied"
    assert sent == [{"id": "r-1", "choice": "keep-blocked"}]   # the tick keeps only a lasting allow to the project
    held = _post(v1, "/api/v1/asks/r-1/answer", {"answer": "all"})
    assert held.status_code == 428
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _post(v1, "/api/v1/asks/r-1/answer", {"answer": "all"}).status_code == 200
    assert sent[-1] == {"id": "r-1", "choice": "all"}


def test_one_bad_answer_entry_is_dropped_never_the_whole_ask_read():
    """The engine owner's review of F2b (LES-PENDING-72c44c: read a stored list entry by entry): an answer entry that is not a
    mapping, or names no choice, is dropped alone; the ask and its good answers stay. Answers that are not a list are
    none."""
    front = load_blackbox("shields").front
    row = {"id": "r-1", "agent": "codex", "permission": "docker",
           "answers": [{"choice": "once", "label": "Allow once"}, "junk", {"label": "no choice"}, {"choice": ""}]}
    assert front.OpenAsk.of(row).answers == (("once", "Allow once"),)
    assert front.OpenAsk.of({**row, "answers": "not a list"}).answers == ()


def test_real_denials_through_v1_make_the_held_back_line_v1_serves(v1):
    """The card's step 6 end to end, below the browser (asked after the VM check): an agent instance asks for
    keychain items one after another, the person denies each through v1's own answer route, and after the store's
    limit Blackbox stops asking — the one line v1's held-back read serves, in the shield's words. Nothing is faked:
    the real request store, its limits and the real answer path."""
    import time
    requests = load_blackbox("shields.files.sandbox.permissions.requests")
    requests.reset()
    start = time.time() - 600   # within the cool-down window, a minute apart (the store's new-per-minute bound)
    for n in range(requests.DENIED_TARGETS):
        asked = requests.raise_request("keychain-items", "claude-code", "claude-code:s1", "",
                                       f"security find-generic-password -s item-{n}", now=start + 61 * n, target=f"item-{n}")
        assert asked is not None
        denied = _post(v1, f"/api/v1/asks/{asked.id}/answer", {"answer": "deny"})
        assert denied.status_code == 200 and denied.json()["state"] == "denied"
    assert requests.raise_request("keychain-items", "claude-code", "claude-code:s1", "", "one more",
                                  now=start + 61 * requests.DENIED_TARGETS, target="item-new") is None   # not asked
    (line,) = v1.client.get("/api/v1/asks/held-back", headers=_owner(v1)).json()["items"]
    assert (line["agent"], line["instance"], line["capability"]) == ("claude-code", "claude-code:s1", "keychain-items")
    assert line["text"].startswith("Claude Code asked for") and "stopped asking" in line["text"]
    requests.reset()


def test_on_a_machine_that_can_not_sandbox_the_card_says_so_and_offers_no_sandbox_control(v1, monkeypatch):
    """The reviewer's Low: the card itself where no agent sandbox runs (a container, the Linux test VM). It answers
    File Shield's "not here" view whole: the reason, every sandbox permission not controllable with that reason, the
    hook-enforced ones still settable (each agent a rule may name stays, none of them sandboxed), and no never-list or
    restart list."""
    why = "Agents can not be sandboxed on this machine: user namespaces are off."
    monkeypatch.setattr(load_blackbox("shields.files.sandbox").platform, "unavailable", lambda: why)
    answer = _card(v1)
    assert answer.status_code == 200
    card, view = answer.json(), _shield_view()
    assert card["sandbox_unavailable"] == why
    assert card["never"] == [] and card["restart_needed"] == []
    assert card["scope_agents"] and not any(agent["sandboxed"] for agent in card["scope_agents"])
    route = {row["id"]: row["route"] for row in view["permissions"]}   # the shield's own: v1 does not carry it
    hook = [row for row in card["permissions"] if route[row["id"]] == "hook"]
    sandboxed = [row for row in card["permissions"] if route[row["id"]] != "hook"]
    assert sandboxed and all(not row["controllable"] and row["note"] == why for row in sandboxed)
    assert hook and all(row["controllable"] for row in hook)
    for name, key in LISTS.items():
        assert [row[key] for row in card[name]] == [row[key] for row in view.get(name) or ()], name
