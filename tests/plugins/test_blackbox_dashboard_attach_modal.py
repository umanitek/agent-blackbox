"""The dashboard's attach modal and its agents refresh read and switch the agents through the engine's v1 API
(engine SDK M2, the agents screen's move, 5 of 5; DEC-298).

index.html's own code — the modal ("Manage local agents" / "Attach agent") and the Connected agents refresh button —
is run in Node by the page harness (tests/plugins/agent_views_render.mjs, ``index`` mode: the page's functions by
name, no browser, no server), every answer taken from the real v1 routes over a fake home (the main Hermes home,
protected, and a ``work`` profile, not):

* the modal lists ``agents.list`` (a developer's own ``custom:`` agent is not one it can attach to), each ticked as
  protected, an agent not found greyed out with its reason; nothing is read from ``/api/attach-targets``;
* Save switches each listed agent by its v1 id (``agents.protect``), switches off first; all applied, the modal
  closes and the page polls; nothing is posted to ``/api/agents/protection``;
* a switch off is held (428): the page's approvals dialog (approvals.js) asks; "Keep protection on" leaves the modal
  open saying why it was not saved, with the change's reasons; "Confirm with your password" sends the same switch
  again and it applies;
* a refusal is said in the engine's words, by the agent's folder; a view with no session key (the read-only view, DEC-332)
  reads v1 with no token (its proxy adds the viewer key), so the modal lists what the view reads — no folder — and Save
  sends nothing; a change that view's proxy refuses says changes are switched off in this view;
* the refresh starts ``agents.rescan`` and waits on its job (``jobs.get``) before the page polls, never
  ``/api/agents/rescan``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:  # older Hermes
    import yaml

STATIC = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "dashboard" / "static"
RENDER = Path(__file__).with_name("agent_views_render.mjs")
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node runs the page's own code")

#: The page's functions the modal and the refresh are made of (index.html), and stand-ins for the rest of the page. WHY
#: the page's own fetch helpers too: the page before the move (which used them) runs the same way — its red proof.
BLOCKS = ["function $(", "function esc(", "function fwLabel(", "function getJSON(", "var __bbToken", "function getSessionToken(",
          "var READ_ONLY_VIEW_MESSAGE", "function postJSON(", "var attachTargets", "function renderAttachTargets(",
          "function v1(", "function attachRow(", "function scanAttachTargets(", "var ATTACH_REFUSED",
          "var ATTACH_HELD", "function attachRefusal(", "function attachSelected(",
          "function openAttachModal(", "function closeAttachModal(", "var agentsRefreshBusy", "var RESCAN_CHECK_MS",
          "function rescanFinished(", "function refreshAgents("]
PRELUDE = ("function fwIcon() { return ''; }\nfunction fwColor() { return ''; }\n"
           "function poll() { var count = document.getElementById('polled'); count.textContent = String(Number(count.textContent) + 1); "
           "return Promise.resolve(); }")
ELEMENTS = [["div", "attach-modal"], ["div", "attach-list"], ["div", "attach-status"], ["button", "agents-refresh"], ["div", "polled"]]
OLD_ROUTES = ("/api/attach-targets", "/api/agents/protection", "/api/agents/rescan")


@pytest.fixture
def screen(tmp_path, monkeypatch):
    """The real v1 app over a fake home: the main Hermes home (protected) and its ``work`` profile (not), and one
    developer's own agent bound by name."""
    home = tmp_path / "home"
    main = home / ".hermes"
    (main / "profiles" / "work").mkdir(parents=True)
    (main / "config.yaml").write_text(yaml.safe_dump({"plugins": {"enabled": []}}), encoding="utf-8")
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.setenv("HERMES_HOME", str(main))
    monkeypatch.delenv("BLACKBOX_AUTO_ATTACH", raising=False)
    v1 = build_v1(tmp_path, monkeypatch)
    load_blackbox("attach").attach_hermes(main)
    monkeypatch.setattr(load_blackbox("engine.custom_agents"), "bound", lambda: {"my-tool": {}})
    as_plain_program(v1)
    v1.main, v1.work = main, main / "profiles" / "work"
    return v1


def _owner(v1):
    return {"X-Blackbox-Token": v1.bearer}


def _agents(v1):
    answer = v1.client.get("/api/v1/agents", headers=_owner(v1))
    assert answer.status_code == 200, answer.text
    return answer.json()


def _switch(v1, agent, on):
    """The real v1 answer to switching *agent* (a v1 Agent row) *on* or off: (its path, status, body)."""
    path = f"/api/v1/agents/{agent['id']}/protection"
    answer = v1.client.post(path, headers=_owner(v1), json={"on": on})
    return path, answer.status_code, answer.json()


def _by_folder(listed, folder):
    agent, = [row for row in listed["items"] if row["folder"] == str(folder)]
    return agent


def _index_of(listed, folder):
    """The modal's row number (its checkbox's data-i) of the agent in *folder*: the list without custom agents."""
    return str([row["folder"] for row in listed["items"] if not row["custom"]].index(str(folder)))


def _in_list_order(listed, paths):
    """*paths* ({agent id: its protection path}) in the order the modal lists the agents (and so switches them)."""
    return [paths[row["id"]] for row in listed["items"] if row["id"] in paths]


def _run(tmp_path, *, answers=(), sequence=None, checks=None, run=(), scripts=()):
    fixture = tmp_path / "fixture.json"
    fixture.write_text(json.dumps({
        "scripts": [str(STATIC / name) for name in scripts], "answers": list(answers), "sequence": sequence or {},
        "index": {"file": str(STATIC / "index.html"), "blocks": BLOCKS, "prelude": PRELUDE}, "elements": ELEMENTS,
        "checks": checks or {}, "run": list(run), "show": [element_id for _tag, element_id in ELEMENTS]}), encoding="utf-8")
    result = subprocess.run([NODE, str(RENDER), str(fixture)], capture_output=True, text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr[-2000:]
    drawn = json.loads(result.stdout)
    assert drawn["errors"] == [], drawn["errors"]
    assert not any(path.startswith(OLD_ROUTES) for path in drawn["fetched"]), drawn["fetched"]
    return drawn


def _polls(drawn):
    return int(drawn["shown"]["polled"]["text"] or 0)


def test_the_modal_lists_the_agents_v1_lists_without_a_custom_one(screen, tmp_path):
    listed = _agents(screen)
    assert any(row["custom"] for row in listed["items"])   # the developer's own agent is in v1's list ...
    drawn = _run(tmp_path, answers=[["/api/v1/agents", listed]], run=["openAttachModal()"])
    assert "/api/v1/agents" in drawn["fetched"], drawn["fetched"]
    rows = drawn["shown"]["attach-list"]["text"]
    assert "my-tool" not in rows and "Custom" not in rows   # ... and not in the modal: it is not one to attach to
    assert rows.count('class="attach-row"') == 2 and rows.count('class="attach-row disabled"') == 1
    assert str(screen.main) in rows and str(screen.work) in rows
    assert f'data-i="{_index_of(listed, screen.main)}" checked' in rows and f'data-i="{_index_of(listed, screen.work)}" checked' not in rows
    assert "OpenClaw was not detected on this machine." in rows   # not found: greyed out, with its reason
    assert drawn["shown"]["attach-status"]["text"] == "Select agents to protect."
    assert "open" in drawn["shown"]["attach-modal"]["className"].split()


def test_the_modal_says_so_when_v1_can_not_list_the_agents(screen, tmp_path):
    drawn = _run(tmp_path, run=["openAttachModal()"])   # no answer: v1's 404
    assert "/api/v1/agents" in drawn["fetched"]
    assert "Could not scan local agents." in drawn["shown"]["attach-list"]["text"]


def test_save_switches_each_agent_by_its_v1_id_and_closes(screen, tmp_path):
    listed = _agents(screen)
    main, work = _by_folder(listed, screen.main), _by_folder(listed, screen.work)
    main_path, _, main_on = _switch(screen, main, True)
    work_path, status, work_on = _switch(screen, work, True)
    assert status == 200 and work_on["protected"] is True
    drawn = _run(tmp_path, answers=[["/api/v1/agents", listed], [main_path, main_on], [work_path, work_on]],
                 checks={_index_of(listed, screen.work): True}, run=["openAttachModal()", "attachSelected()"])
    assert drawn["posted"] == [[main_path, {"on": True}], [work_path, {"on": True}]]
    assert "open" not in drawn["shown"]["attach-modal"]["className"].split() and _polls(drawn) == 1


def test_a_held_switch_off_the_person_keeps_on_is_not_saved_and_says_why(screen, tmp_path):
    listed = _agents(screen)
    main, work = _by_folder(listed, screen.main), _by_folder(listed, screen.work)
    path, status, held = _switch(screen, main, False)
    assert status == 428 and held["approval"]["reasons"], held
    work_path, status, work_off = _switch(screen, work, False)   # off already: applied at once, nothing asked
    assert status == 200, work_off
    drawn = _run(tmp_path, answers=[["/api/v1/agents", listed], [work_path, work_off]], sequence={path: [[428, held]]},
                 scripts=["approvals.js"], checks={_index_of(listed, screen.main): False},
                 run=["openAttachModal()", "attachSelected()", ["click", "Keep protection on"]])
    # The held switch stops the save there: no switch listed after it is sent.
    sent = [[each, {"on": False}] for each in _in_list_order(listed, {main["id"]: path, work["id"]: work_path})]
    assert drawn["posted"] == sent[:sent.index([path, {"on": False}]) + 1], drawn["posted"]
    assert drawn["shown"]["attach-status"]["text"] == ("Not saved. Turning protection down needs your confirmation. · "
                                                       + " · ".join(held["approval"]["reasons"]))
    assert "open" in drawn["shown"]["attach-modal"]["className"].split() and _polls(drawn) == 0


def test_a_held_switch_off_the_person_confirms_is_sent_again_and_applies(screen, tmp_path):
    listed = _agents(screen)
    main, work = _by_folder(listed, screen.main), _by_folder(listed, screen.work)
    path, _, held = _switch(screen, main, False)
    assert load_blackbox("approvals").STORE.approve_confirmed(held["approval"]["id"])
    _, status, applied = _switch(screen, main, False)
    assert status == 200 and applied["protected"] is False, applied
    work_path, status, work_off = _switch(screen, work, False)   # off already: applied at once, nothing asked
    assert status == 200, work_off
    drawn = _run(tmp_path, answers=[["/api/v1/agents", listed], ["/api/approvals/confirm", {"ok": True}], [work_path, work_off]],
                 sequence={path: [[428, held], [200, applied]]}, scripts=["approvals.js"],
                 checks={_index_of(listed, screen.main): False},
                 run=["openAttachModal()", "attachSelected()", ["click", "Confirm with your password"]])
    confirmed = [[path, {"on": False}], ["/api/approvals/confirm", {"id": held["approval"]["id"]}], [path, {"on": False}]]
    sent = {path: confirmed, work_path: [[work_path, {"on": False}]]}
    assert drawn["posted"] == [row for each in _in_list_order(listed, {main["id"]: path, work["id"]: work_path})
                               for row in sent[each]], drawn["posted"]
    assert "open" not in drawn["shown"]["attach-modal"]["className"].split() and _polls(drawn) == 1


def test_a_refused_switch_is_said_in_the_engines_words_by_the_agents_folder(screen, tmp_path):
    listed = _agents(screen)
    main = _by_folder(listed, screen.main)
    path = f"/api/v1/agents/{main['id']}/protection"
    # WHY the work folder's real answer: the modal switches its unticked agent off first, and that switch must
    # succeed for main's refusal to be the one shown (an unanswered path is answered with the agents list, which the
    # client rightly refuses to read as an Agent).
    work_path, _, work_off = _switch(screen, _by_folder(listed, screen.work), False)
    refused = {"error": {"code": "invalid_request", "message": "its config is not writable", "doc_url": "", "request_id": ""}}
    drawn = _run(tmp_path, answers=[["/api/v1/agents", listed], [work_path, work_off]], sequence={path: [[400, refused]]},
                 run=["openAttachModal()", "attachSelected()"])
    assert [posted for posted, _body in drawn["posted"]] == [work_path, path]   # work off first, then main refused
    assert drawn["shown"]["attach-status"]["text"] == f"Not saved. {screen.main}: its config is not writable"
    assert _polls(drawn) == 0


def test_a_view_with_no_session_key_lists_what_the_view_reads_and_sends_nothing(screen, tmp_path):
    viewer = {"X-Blackbox-Token": load_blackbox("engine").viewer_token(screen.token)}   # what the view's proxy adds
    viewed = screen.client.get("/api/v1/agents", headers=viewer)
    assert viewed.status_code == 200, viewed.text
    drawn = _run(tmp_path, answers=[["/api/v1/agents", viewed.json()]], sequence={"/api/session": [[403, {}]]},
                 run=["openAttachModal()", "attachSelected()"])
    rows = drawn["shown"]["attach-list"]["text"]
    assert "/api/v1/agents" in drawn["fetched"] and "Could not scan local agents." not in rows
    assert str(screen.main) not in rows and str(screen.work) not in rows   # the view reads no folder
    assert drawn["shown"]["attach-status"]["text"] == "No local agents found." and drawn["posted"] == []


def test_a_switch_the_read_only_views_proxy_refuses_says_changes_are_off_here(screen, tmp_path):
    listed = _agents(screen)
    refused = {"error": {"code": "not_authorized", "message": "this route needs a credential", "doc_url": "",
                         "request_id": "r", "retryable": False, "details": {}, "param": ""}}
    drawn = _run(tmp_path, answers=[["/api/v1/agents", listed]],
                 sequence={"/api/session": [[403, {}]], "/api/v1/agents/": [[401, refused]]},
                 run=["openAttachModal()", "attachSelected()"])
    assert drawn["posted"], drawn["fetched"]   # the switch was sent (with no token: the proxy adds none to a change)
    assert drawn["shown"]["attach-status"]["text"].startswith("Changes are switched off in this view")


def test_the_refresh_waits_for_the_rescan_job_then_polls(screen, tmp_path):
    started = screen.client.post("/api/v1/agents/rescan", headers=_owner(screen), json={})
    assert started.status_code == 200, started.text
    job = started.json()
    finished = screen.client.get(f"/api/v1/jobs/{job['id']}", headers=_owner(screen)).json()
    running = {**job, "state": "running", "finished_at": None}   # the start's answer, as a rescan still under way says it
    drawn = _run(tmp_path, answers=[["/api/v1/agents/rescan", running], [f"/api/v1/jobs/{job['id']}", {**finished, "state": "done"}]],
                 run=["refreshAgents()"])
    assert drawn["posted"] == [["/api/v1/agents/rescan", {}]]
    assert f"/api/v1/jobs/{job['id']}" in drawn["fetched"] and _polls(drawn) == 1
    assert drawn["shown"]["agents-refresh"]["disabled"] is False and "spinning" not in drawn["shown"]["agents-refresh"]["className"]


def test_the_refresh_still_polls_when_v1_can_not_start_a_rescan(tmp_path):
    drawn = _run(tmp_path, run=["refreshAgents()"])   # no answer: v1's 404, fail-open
    assert drawn["posted"] == [["/api/v1/agents/rescan", {}]] and _polls(drawn) == 1
