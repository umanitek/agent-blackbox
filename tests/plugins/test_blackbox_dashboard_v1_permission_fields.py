"""The sandbox permissions' last fields and write on v1: contract item (7) of a companion app's move onto the engine
SDK (DEC-298), on the real dashboard app with File Shield's real endpoints, the real approvals judge and the real store.
Contracts:

* ``permissions.folders_set`` (``POST /api/v1/permissions/folders``) is File Shield's ``folder-set``: a new folder rule
  and a narrowing (read -> none) apply at once and answer the card; a widening (none -> read) waits for the person
  (428, the sandbox permissions' judge) and applies once approved; an agent is refused; a bad body is a 400 naming the
  field; a scope the shield refuses keeps its words;
* ``PermissionChange.ports`` reaches the shield as ``permission-set``'s ``ports``: a port opened while local-ports is
  blocked is a loosening (held), and once approved the card's rule carries the ports;
* the catalogue carries each permission's ``ports`` (whether it takes a list of ports) and the ``hooks_only_note``
  exactly as File Shield's ``permissions`` view gives them, and each agent waiting for a restart its ``pid``;
* an ask carries the shield's ``name``, ``cost``, ``agent_name``, ``project`` and ``text`` for the OWNER (the old
  ``permission-requests`` read is the owner's: it needs the session token); an agent reading or opening its own ask
  gets none of them;
* both clients send ``permissions.folders_set``: the Python client's ``bb.permissions.set_folder(path, access, agent=,
  project=)`` and the TypeScript client's ``permissions.setFolder(path, access, {agent, project})`` post the
  ``FolderSet`` body and answer as every other permissions write: a ``Change`` applied with the card, or held with its
  approval for a widening.

``sandbox.sync`` is faked (it writes launchers and shell startup files), as are the tracker's sandboxed runs. The
settings writes are real (a temp home).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import types
from pathlib import Path

import pytest

from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

CARD = "/api/v1/permissions/catalogue"
FOLDERS = "/api/v1/permissions/folders"
#: The ask's fields only the owner reads, as the old ``permission-requests`` row names them.
OWNER_ASK_FIELDS = ("name", "cost", "agent_name", "project", "text")


class _Run:
    def __init__(self, agent, instance, pid, profile):
        self.agent, self.instance, self.pid, self.profile = agent, instance, pid, profile


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    sandbox = load_blackbox("shields.files.sandbox")
    monkeypatch.setattr(sandbox, "sync", lambda *_a: {})
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)   # a machine that can run the agent sandbox
    runs = [_Run("codex", "codex:1", 4242, "/x.sb#1")]
    monkeypatch.setattr(load_blackbox("agent_hooks").owners, "sandboxed_runs", lambda: list(runs))
    monkeypatch.setattr(sandbox, "stale_runs", lambda seen: [run for run in seen if run.instance == "codex:1"])
    return app


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _post(v1, path, body):
    return v1.client.post(path, headers=_owner(v1), json=body)


def _card(v1):
    return v1.client.get(CARD, headers=_owner(v1)).json()


def _shield_view():
    return load_blackbox("shields").card_view(runs=load_blackbox("engine.instances").sandboxed_runs)


def _folders(answer):
    return [(row["path"], row["access"], row["agent"]) for row in answer["folders"]]


# -- permissions.folders_set ------------------------------------------------------------------------------------------


def test_a_new_folder_rule_and_a_narrowing_apply_at_once_and_answer_the_card(v1):
    rule = {"path": "~/Secrets", "agent": "codex"}
    added = _post(v1, FOLDERS, {**rule, "access": "read"})
    assert added.status_code == 200, added.json()
    assert _folders(added.json()) == [("~/Secrets", "read", "codex")] and "permissions" in added.json()
    narrowed = _post(v1, FOLDERS, {**rule, "access": "none"})
    assert narrowed.status_code == 200 and _folders(narrowed.json()) == [("~/Secrets", "none", "codex")]
    assert _folders(_card(v1)) == [("~/Secrets", "none", "codex")]


def test_a_widening_waits_for_the_person_then_applies_once_approved(v1):
    approvals = load_blackbox("approvals")
    rule = {"path": "~/Secrets", "agent": "codex", "project": "~/work/shop"}
    assert _post(v1, FOLDERS, {**rule, "access": "none"}).status_code == 200
    held = _post(v1, FOLDERS, {**rule, "access": "read"})
    assert held.status_code == 428 and held.json()["approval"]["state"] == "waiting"
    assert "read" in held.json()["approval"]["summary"]   # the sandbox permissions' judge's words
    assert _folders(_card(v1)) == [("~/Secrets", "none", "codex")]   # nothing changed meanwhile
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _post(v1, FOLDERS, {**rule, "access": "read"})
    assert done.status_code == 200 and _folders(done.json()) == [("~/Secrets", "read", "codex")]
    assert done.json()["folders"][0]["project"] == "~/work/shop"


def test_an_agent_is_refused_setting_a_folder_rule(v1):
    as_agent(v1)
    assert v1.client.post(FOLDERS, json={"path": "~/Secrets", "access": "read"}).status_code == 403
    assert _card(v1)["folders"] == []


@pytest.mark.parametrize("body, param", [
    ({"access": "none"}, "path"),
    ({"path": "~/Secrets"}, "access"),
    ({"path": "~/Secrets", "access": "write"}, "access"),
    ({"path": 7, "access": "none"}, "path"),
    ({"path": "~/Secrets", "access": "none", "agents": ["codex"]}, "agents"),
])
def test_a_bad_folder_body_is_refused_naming_the_field(v1, body, param):
    refused = _post(v1, FOLDERS, body)
    assert refused.status_code == 400, refused.json()
    assert (refused.json()["error"]["code"], refused.json()["error"]["param"]) == ("invalid_request", param)


def test_a_folder_scope_the_shield_refuses_keeps_its_words(v1):
    refused = _post(v1, FOLDERS, {"path": "~/Secrets", "access": "none", "agent": "not-an-agent"})
    assert refused.status_code == 400 and "unknown agent" in refused.json()["error"]["message"]
    too_broad = _post(v1, FOLDERS, {"path": "~", "access": "none"})
    assert too_broad.status_code == 400 and "Name one folder" in too_broad.json()["error"]["message"]


# -- PermissionChange.ports -------------------------------------------------------------------------------------------


def test_ports_reach_the_shield_and_a_port_opened_while_blocked_waits_for_the_person(v1):
    approvals = load_blackbox("approvals")
    change = {"capability": "local-ports", "mode": "block", "agents": ["codex"], "ports": [5432, 3000]}
    held = _post(v1, "/api/v1/permissions", change)
    assert held.status_code == 428 and "5432" in held.json()["approval"]["summary"]
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    assert _post(v1, "/api/v1/permissions", change).status_code == 200
    (rule,) = [row for row in _card(v1)["rules"] if row["permission"] == "local-ports"]
    assert (rule["agent"], rule["mode"], rule["ports"]) == ("codex", "block", [3000, 5432])


def test_ports_that_are_not_port_numbers_are_refused_naming_the_field(v1):
    refused = _post(v1, "/api/v1/permissions", {"capability": "local-ports", "mode": "block", "ports": ["x"]})
    assert refused.status_code == 400 and refused.json()["error"]["param"] == "ports[0]"


# -- the catalogue's ports, hooks-only note and restart pid -----------------------------------------------------------


def test_the_catalogue_carries_each_permissions_ports_and_the_hooks_only_note_as_the_shield_gives_them(v1):
    card, view = _card(v1), _shield_view()
    assert [(row["id"], row["ports"]) for row in card["permissions"]] == \
        [(row["id"], row["ports"]) for row in view["permissions"]]
    assert {row["id"]: row["ports"] for row in card["permissions"]}["local-ports"] is True
    assert card["hooks_only_note"] == view["hooks_only_note"]
    assert card["hooks_only_note"] == load_blackbox("shields.files.sandbox.permissions.api").HOOKS_ONLY_NOTE


def test_an_agent_waiting_for_a_restart_carries_its_pid(v1):
    (waiting,) = _card(v1)["restart_needed"]
    assert (waiting["instance"], waiting["pid"]) == ("codex:1", 4242)


# -- the ask's owner fields -------------------------------------------------------------------------------------------


def _real_ask(monkeypatch):
    """One open ask, as File Shield's own request store holds it: the shield's real ``row`` shapes what is shown."""
    requests = load_blackbox("shields.files.sandbox.permissions.requests")
    model = load_blackbox("shields.files.sandbox.permissions.model")
    asked = model.PermissionRequest(id="r-1", permission="docker", agent="codex", instance="codex:1",
                                    project="/Users/me/shop", what="build the image", digest="d", pid=4242, created=5.0)
    monkeypatch.setattr(requests, "pending", lambda *_a, **_k: [asked])
    monkeypatch.setattr(requests, "held_back", lambda *_a, **_k: [])
    return asked


def test_the_owner_reads_an_asks_name_cost_agent_name_project_and_text_as_the_shield_words_them(v1, monkeypatch):
    asked = _real_ask(monkeypatch)
    row = load_blackbox("shields.files.sandbox.permissions.answers").row(asked)
    (shown,) = v1.client.get("/api/v1/asks", headers=_owner(v1)).json()["items"]
    assert {field: shown[field] for field in OWNER_ASK_FIELDS} == {field: row[field] for field in OWNER_ASK_FIELDS}
    assert (shown["agent_name"], shown["project"]) == ("Codex", "/Users/me/shop")
    assert shown["name"] and shown["cost"] and shown["text"].startswith("Codex in /Users/me/shop wants to use")


def _agents_own_ask(v1, monkeypatch):
    """One open ask of the agent's own instance, with every owner field filled; the next request is that agent's.
    Answers what the agent reads (``permissions.requests``) and what opening it answers (``permissions.request``)."""
    shields, front = load_blackbox("shields"), load_blackbox("shields").front
    own = front.OpenAsk.of({"id": "r-1", "agent": "codex", "permission": "docker", "what": "build", "created": 5.0,
                            "instance": "codex:mine", "name": "Docker", "cost": "it can run any image",
                            "agent_name": "Codex", "project": "/Users/me/shop", "text": "Codex wants to use Docker."})
    monkeypatch.setattr(front, "open_asks", lambda: (own,))
    monkeypatch.setattr(load_blackbox("agent_hooks"), "instance_of", lambda agent, pid: "codex:mine")
    monkeypatch.setattr(shields, "request_permission", lambda *_a, **_k: own)
    as_agent(v1, "codex")
    (mine,) = v1.client.get("/api/v1/asks").json()["items"]
    opened = v1.client.post("/api/v1/asks", json={"capability": "docker", "what": "build"}).json()
    return mine, opened


def test_an_agent_reading_or_opening_its_own_ask_gets_none_of_the_owners_fields(v1, monkeypatch):
    mine, opened = _agents_own_ask(v1, monkeypatch)
    for answer in (mine, opened):
        assert answer["id"] == "r-1" and {field: answer[field] for field in OWNER_ASK_FIELDS} == \
            dict.fromkeys(OWNER_ASK_FIELDS, ""), answer
    (owned,) = v1.client.get("/api/v1/asks", headers=_owner(v1)).json()["items"]
    assert (owned["name"], owned["agent_name"], owned["text"]) == ("Docker", "Codex", "Codex wants to use Docker.")


def test_an_agents_ask_never_carries_the_owners_sentence_in_another_field(v1, monkeypatch):
    """``detail`` held File Shield's sentence for the person (the owner-only ``text``) for every caller: an agent read
    "Codex wants to use Docker." there. No field of an agent's ask, on either route, carries an owner-only value."""
    mine, opened = _agents_own_ask(v1, monkeypatch)
    owner_values = {"Docker", "it can run any image", "Codex", "/Users/me/shop", "Codex wants to use Docker."}
    for answer in (mine, opened):
        assert answer["detail"] == "", answer
        assert not owner_values & {value for value in answer.values() if isinstance(value, str)}, answer
    (owned,) = v1.client.get("/api/v1/asks", headers=_owner(v1)).json()["items"]
    assert owned["detail"] == "Codex wants to use Docker."   # the owner still reads it before answering

# -- the clients' set_folder / setFolder ------------------------------------------------------------------------------

#: The TypeScript client's built namespaces (committed ``dist``), and the node run's limit (LES-268).
TS_NAMESPACES = (Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"
                 / "namespaces.js")
NODE_SECONDS = 60


class _Bridge:
    """The Python client's connection, answered by the real v1 app with the owner's bearer."""

    def __init__(self, v1):
        self.v1, self.sent = v1, []

    def request(self, method, path, query=None, body=None, **_options):
        self.sent.append((method, path, body))
        answer = (self.v1.client.get(path, headers=_owner(self.v1), params=query or {}) if method == "GET"
                  else _post(self.v1, path, body))
        return types.SimpleNamespace(status=answer.status_code, body=answer.json(), replayed=False)


def test_the_python_clients_set_folder_sends_folders_set_and_answers_a_change(v1):
    from blackbox import models, namespaces
    bridge = _Bridge(v1)
    permissions = namespaces.Permissions(bridge)
    applied = permissions.set_folder("~/Secrets", "none", agent="codex", project="~/work/shop")
    assert applied.applied and isinstance(applied.value, models.PermissionCatalogue)
    assert [(each.path, each.access, each.agent) for each in applied.value.folders] == [("~/Secrets", "none", "codex")]
    held = permissions.set_folder("~/Secrets", "read", agent="codex", project="~/work/shop")
    assert not held.applied and held.approval.state == "waiting"
    body = {"path": "~/Secrets", "access": "none", "agent": "codex", "project": "~/work/shop"}
    assert bridge.sent == [("POST", FOLDERS, body), ("POST", FOLDERS, {**body, "access": "read"})]
    assert [(each.access, each.agent) for each in permissions.set_folder("~/Notes", "read").value.folders
            if each.path == "~/Notes"] == [("read", "")]   # agent and project default to every one


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_clients_set_folder_sends_the_same_body_and_answers_a_change(v1):
    rule = {"path": "~/Secrets", "agent": "codex", "project": "~/work/shop"}
    applied, held = _post(v1, FOLDERS, {**rule, "access": "none"}), _post(v1, FOLDERS, {**rule, "access": "read"})
    assert (applied.status_code, held.status_code) == (200, 428)
    answers = [{"status": each.status_code, "body": each.json(), "requestId": "r"} for each in (applied, held)]
    script = f"""
      const {{ Permissions }} = await import({json.dumps(TS_NAMESPACES.as_uri())});
      const answers = {json.dumps(answers)}; const sent = [];
      const connection = {{ request: async (method, path, options = {{}}) => {{
        sent.push([method, path, options.body ?? null]); return answers.shift(); }} }};
      const permissions = new Permissions(connection);
      const scope = {{ agent: "codex", project: "~/work/shop" }};
      const first = await permissions.setFolder("~/Secrets", "none", scope);
      const second = await permissions.setFolder("~/Secrets", "read", scope);
      const folders = first.value.folders.map((f) => [f.path, f.access]);
      console.log(JSON.stringify({{ sent, applied: first.applied, folders,
                                    heldApplied: second.applied, approval: second.approval.state }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=NODE_SECONDS, check=True).stdout)
    sent = [["POST", FOLDERS, {**rule, "access": "none"}], ["POST", FOLDERS, {**rule, "access": "read"}]]
    assert shown["sent"] == sent
    assert shown["applied"] is True and shown["folders"] == [["~/Secrets", "none"]]
    assert shown["heldApplied"] is False and shown["approval"] == "waiting"
