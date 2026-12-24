"""A save never changes a sandbox rule it was not asked to change (``permissions.section``): every rule is
written back exactly as it is stored, also one that can not be read at the moment because its project's
folder is a link right now, whichever way the save is made — an "Always" answer, a permission or folder
change, or the whole section through Settings.

A question names the change itself and says beside it how many stored rows can not be read; a stricter
change asks nothing. A row that can not be read is listed, and the person can take it out.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _v1_card import catalogue_answer

from plugins.blackbox import approvals, shields
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.shields.files import api, sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import grants, requests
from plugins.blackbox.shields.shield_api import ShieldApiError

LINKED = {"permission": "docker", "mode": "block", "project": "~/team/shop"}
TOMORROW = {"permission": "a-permission-of-tomorrow", "mode": "block"}
PORTS = {"ports": [5432, 3000], "mode": "block", "permission": "local-ports", "agent": ""}   # readable, in its own spelling
FOLDER = {"path": "~/team/clients", "access": "none"}


@pytest.fixture
def entry(tmp_path, monkeypatch):
    """A stored section whose docker rule and folder rule name places under ``~/team``, a link right now."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    (home / "elsewhere" / "shop").mkdir(parents=True)
    (home / "team").symlink_to(home / "elsewhere")
    monkeypatch.setattr(sandbox, "sync", dict)
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code"]}},
                   "agent_sandbox": {"permissions": copy.deepcopy([LINKED, PORTS, TOMORROW]), "folders": [dict(FOLDER)]}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    requests.reset()
    grants.reset()
    yield state
    requests.reset()


def _all_there(entry) -> None:
    section = entry["agent_sandbox"]
    for row in (LINKED, PORTS, TOMORROW):
        assert section["permissions"].count(row) == 1, (row, section["permissions"])
    assert section["folders"].count(FOLDER) == 1


def test_an_always_answer_adds_its_rule_and_keeps_the_rest(entry):
    request = requests.raise_request("open-apps", "claude-code", "s-1", "~/work", "x")
    api.API.writes["permission-answer"](None, {"id": request.id, "choice": "always"})
    _all_there(entry)
    assert {"permission": "open-apps", "mode": "allow", "agent": "claude-code", "project": "~/work"} in entry["agent_sandbox"]["permissions"]


@pytest.mark.parametrize("name, body", [
    ("permission-set", {"permission": "open-apps", "mode": "block"}), ("permission-clear", {"permission": "open-apps"}),
    ("folder-set", {"path": "~/other", "access": "none"}), ("folder-clear", {"path": "~/other"})])
def test_each_permission_write_keeps_the_rest(entry, name, body):
    api.API.writes[name](None, body)
    _all_there(entry)


def test_a_rule_the_write_names_does_change(entry):
    api.API.writes["permission-set"](None, {"permission": "local-ports", "mode": "block", "ports": [8080]})
    rows = entry["agent_sandbox"]["permissions"]
    assert PORTS not in rows and {"permission": "local-ports", "mode": "block", "ports": [8080]} in rows and LINKED in rows
    api.API.writes["permission-clear"](None, {"permission": "local-ports"})
    assert [row["permission"] for row in entry["agent_sandbox"]["permissions"]] == ["docker", "a-permission-of-tomorrow"]


def test_the_rule_is_in_force_again_once_its_folder_is_back(entry, tmp_path):
    api.API.writes["permission-set"](None, {"permission": "open-apps", "mode": "block"})
    home = tmp_path.resolve()
    (home / "team").unlink()
    (home / "elsewhere").rename(home / "team")
    assert permissions.decide("docker", "codex", str(home / "team" / "shop")) is permissions.Mode.BLOCK


def test_the_whole_section_through_settings_keeps_them_and_a_looser_one_still_asks(entry):
    approvals.SECTION_JUDGES[shields.AGENT_SANDBOX] = shields.agent_sandbox_weakening
    for rows in ([], [LINKED, PORTS, TOMORROW]):   # as a page that shows only readable rules sends it, and as stored
        result = kernel_settings.write_settings({"agent_sandbox": {"permissions": copy.deepcopy(rows + [{"permission": "docker", "mode": "allow"}]),
                                                                   "folders": []}})
        assert result["ok"], result
        section = entry["agent_sandbox"]
        assert section["permissions"].count(LINKED) == 1 and section["permissions"].count(TOMORROW) == 1 and section["folders"] == [FOLDER]
        loose = {"agent_sandbox": {"permissions": rows + [{"permission": "open-apps", "mode": "allow"}]}}
        verdict = approvals.judge("/api/settings", loose, approvals.Current())
        assert verdict.reasons and not verdict.problems
    refused = kernel_settings.write_settings({"agent_sandbox": {"permissions": [{"permission": "no-such", "mode": "allow"}]}})
    assert not refused["ok"], "a row that is not stored is still read strictly"


# -- asking while a row can not be read, and taking one out ------------------------------------------


def _asks(name: str, body: dict) -> list[str]:
    return approvals.reasons(f"/api/shields/file-shield/api/{name}", body, approvals.Current())


def test_the_question_names_the_change_and_the_rows_that_can_not_be_read(entry):
    change, beside = _asks("permission-set", {"permission": "docker", "mode": "allow"})
    assert change.startswith("Let every AI agent use Docker (without asking")
    assert beside == "3 other stored sandbox rules can not be read now and stay as stored"
    entry["agent_sandbox"] = {"permissions": [LINKED]}
    assert _asks("permission-set", {"permission": "docker", "mode": "allow"})[1].startswith("1 other stored sandbox rule can not")


def test_a_stricter_change_asks_nothing(entry):
    approvals.SECTION_JUDGES[shields.AGENT_SANDBOX] = shields.agent_sandbox_weakening
    assert _asks("permission-set", {"permission": "docker", "mode": "block"}) == []
    assert _asks("folder-set", {"path": "~/other", "access": "none"}) == []
    stricter = {"agent_sandbox": {"permissions": [PORTS, {"permission": "docker", "mode": "block"}]}}
    assert approvals.reasons("/api/settings", stricter, approvals.Current()) == []


@pytest.mark.parametrize("name, body, row, words", [
    ("folder-clear", {"path": "~/team/clients"}, FOLDER, "~/team/clients"),
    ("permission-clear", {"permission": "docker", "project": "~/team/shop"}, LINKED, "~/team/shop"),
    ("permission-clear", {"permission": "a-permission-of-tomorrow"}, TOMORROW, "a-permission-of-tomorrow")])
def test_a_row_that_can_not_be_read_is_taken_out_by_its_own_words(entry, name, body, row, words):
    asked = _asks(name, body)
    assert asked[0].startswith("Remove a stored sandbox rule") and words in asked[0] and asked[1].startswith("2 other")
    api.API.writes[name](None, body)
    section = entry["agent_sandbox"]
    assert row not in section["permissions"] + section["folders"]
    assert all(other in section["permissions"] + section["folders"] for other in (LINKED, PORTS, TOMORROW, FOLDER) if other != row)


@pytest.mark.parametrize("malformed", ["not a rule", 7, None, {"mode": "block"}, {"path": 5}], ids=repr)
def test_a_malformed_row_is_listed_and_taken_out_by_its_id(entry, malformed):
    entry["agent_sandbox"]["folders"] = [malformed, FOLDER]
    [listed] = [row for row in permissions.view()["unread"] if row["list"] == "folders" and "team" not in row["text"]]
    assert _asks("folder-clear", {"row": listed["id"]})
    api.API.writes["folder-clear"](None, {"row": listed["id"]})
    assert entry["agent_sandbox"]["folders"] == [FOLDER] and entry["agent_sandbox"]["permissions"].count(LINKED) == 1


def test_words_that_mean_a_rule_in_force_take_out_that_rule(entry):
    entry["agent_sandbox"]["permissions"] = [{"permission": "docker", "mode": "sideways"}, {"permission": "docker", "mode": "block"}]
    api.API.writes["permission-clear"](None, {"permission": "docker"})
    assert entry["agent_sandbox"]["permissions"] == [{"permission": "docker", "mode": "sideways"}]


@pytest.mark.skipif(shutil.which("node") is None, reason="node draws the page")
def test_the_page_shows_the_row_with_a_way_to_remove_it(entry, tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox.platform, "unavailable", lambda: None)
    entry["agent_sandbox"] = {"permissions": [], "folders": ["not a rule"]}
    view = api.API.reads["permissions"](None, {})
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps({"answers": [["/permissions/catalogue", catalogue_answer(view)]],
                                   "post": {"/api/v1/permissions/folders/clear": [200, catalogue_answer(view)]},
                                   "clicks": [["permission-rules", "Remove"]]}), encoding="utf-8")
    repo = Path(__file__).resolve().parents[2]
    done = subprocess.run(["node", str(repo / "tests/plugins/files_page_render.mjs"), str(repo / "plugins/blackbox/shields/files/page/files.html"),
                           str(fixture)], capture_output=True, text=True, timeout=60, check=True)
    drawn = json.loads(done.stdout)
    assert "not a rule" in "\n".join(drawn["hosts"]["permission-rules"]) and drawn["errors"] == []
    assert drawn["posts"] == [["/api/v1/permissions/folders/clear", {"row": view["unread"][0]["id"]}]]   # v1 (DEC-302)


def test_a_change_for_every_agent_is_said_once_however_many_projects_have_rules(entry, tmp_path):
    entry["agent_sandbox"] = {"permissions": []}
    for number in range(12):
        (tmp_path / f"a-project-with-a-rather-long-name-{number:02}").mkdir()
        entry["agent_sandbox"]["permissions"].append({"permission": "open-apps", "mode": "block",
                                                      "project": f"~/a-project-with-a-rather-long-name-{number:02}"})
    asked = _asks("permission-set", {"permission": "docker", "mode": "allow"})
    assert asked == ["Let every AI agent use Docker (without asking; was: ask)"] and approvals.system_prompt.fits(asked)


# -- what a question must not leave out, and the order and limit of the stored list ------------------


def test_a_project_rule_that_goes_is_named_beside_the_change_for_everyone(entry, tmp_path):
    (tmp_path / "shop").mkdir()
    entry["agent_sandbox"] = {"permissions": [{"permission": "docker", "mode": "ask", "project": "~/shop"},
                                              {"permission": "open-apps", "mode": "block", "project": "~/shop"}]}
    body = {"agent_sandbox": {"permissions": [{"permission": "docker", "mode": "allow"}, {"permission": "open-apps", "mode": "block", "project": "~/shop"}]}}
    approvals.SECTION_JUDGES[shields.AGENT_SANDBOX] = shields.agent_sandbox_weakening
    assert approvals.reasons("/api/settings", body, approvals.Current()) == [
        "Let every AI agent use Docker (without asking; was: ask)", "Let every AI agent in ~/shop use Docker (without asking; was: ask)"]


def test_the_stored_order_is_kept(entry):
    api.API.writes["permission-set"](None, {"permission": "open-apps", "mode": "block"})
    assert entry["agent_sandbox"]["permissions"] == [LINKED, PORTS, TOMORROW, {"permission": "open-apps", "mode": "block"}]
    api.API.writes["permission-set"](None, {"permission": "local-ports", "mode": "block", "ports": [8080]})
    assert entry["agent_sandbox"]["permissions"][1] == {"permission": "local-ports", "mode": "block", "ports": [8080]}


def test_a_new_rule_never_pushes_a_stored_one_past_the_limit(entry):
    from plugins.blackbox.shields.files.sandbox.permissions import section
    rules = [{"path": f"~/folder-{number}", "access": "none"} for number in range(section.MAX_FOLDERS - 1)]
    entry["agent_sandbox"]["folders"] = [*rules, FOLDER]
    with pytest.raises(ShieldApiError, match="take one out first"):
        api.API.writes["folder-set"](None, {"path": "~/one-more", "access": "none"})
    assert entry["agent_sandbox"]["folders"] == [*rules, FOLDER]
    api.API.writes["folder-clear"](None, {"path": "~/folder-3"})
    api.API.writes["folder-set"](None, {"path": "~/one-more", "access": "none"})
    assert FOLDER in entry["agent_sandbox"]["folders"] and len(entry["agent_sandbox"]["folders"]) == section.MAX_FOLDERS


def test_a_row_with_a_key_that_is_not_text_is_a_row_that_can_not_be_read(entry):
    odd = {True: "x", "path": "~/clients", 3: None}   # YAML reads "on:" as true
    entry["agent_sandbox"]["folders"] = [odd]
    [listed] = [row for row in permissions.view()["unread"] if row["list"] == "folders"]
    approvals.SECTION_JUDGES[shields.AGENT_SANDBOX] = shields.agent_sandbox_weakening
    change = {"agent_sandbox": {"permissions": [{"permission": "open-apps", "mode": "allow"}]}}
    assert approvals.judge("/api/settings", change, approvals.Current()).meaning
    assert len(_asks("permission-set", {"permission": "docker", "mode": "allow"})) == 2
    api.API.writes["folder-clear"](None, {"row": listed["id"]})
    assert entry["agent_sandbox"]["folders"] == []


def test_the_page_reads_hidden_characters_as_their_code(entry):
    entry["agent_sandbox"] = {"permissions": [], "folders": [{"path": "~/a\u202eb", "access": "none"}, "x\u202ey"]}
    view = permissions.view()
    assert view["folders"][0]["shown"] == {"path": "~/a<U+202E>b"} and view["folders"][0]["path"] == "~/a\u202eb"
    assert view["unread"][0]["text"] == "x<U+202E>y"
