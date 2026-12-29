"""The person's own agent history through v1, owner only (engine SDK; the companion app's Settings screen): deleting
the kept text of their prompts, and exporting the history.

The Settings screen deleted with ``POST /api/agent-instances/prompt-text/delete`` and exported with
``POST /api/agent-instances/export``. Contracts of ``settings.delete_prompt_text`` and ``settings.export_history``, on
the real app and the real instance store:
- deleting removes the text from every entry that holds one, at once (the dashboard's route asks for no confirmation:
  it is the person's own data, no protection), answers only how many (``deleted``: no state record — the state is
  read with ``agents.prompt_text``, review: one read of it, never two), and leaves the entries, the findings and the
  audit trail as they were, but for ONE new audit row per delete (review: a delete wrote none) — what happened, how
  many entries, by whom (the caller class: ``owner-program`` through v1, ``dashboard`` through its own route), when —
  and never any prompt text; a delete with nothing to delete still records its row (count 0: the person's action is
  recorded as every owner action is, whatever it found); a body with a field is refused by name;
- the export pages through the dashboard's own export (the same instances in its order, the same timeline entries),
  at most 10 instances a page with the total, and never carries a prompt's text (each entry names its ``entry_id`` for
  the gated kept-prompt read, DEC-290): no answer carries a kept text, so no secret in one can leak;
- an agent, and any program without the owner key, can not delete;
- there is no second read of the state here: ``GET /api/v1/settings/prompt-text`` is not a v1 route (404).
Red on the commit before the delete existed: no v1 route for it (404).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

REPO = Path(__file__).resolve().parents[2]
TS_DIST = REPO / "plugins" / "blackbox" / "sdk" / "typescript" / "dist"
KEY = "claude-code:bbbbbbbbbbbbbbbb"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
KEPT = f"deploy the zebra-quartz release with AWS_SECRET_ACCESS_KEY={SECRET}"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    load_blackbox("agent_hooks.instances").store.reset()   # the store of this home only
    yield built
    load_blackbox("agent_hooks.instances").store.reset()


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _timeline(text=KEPT):
    """One instance: a prompt kept with *text* (written straight to the store, so no redaction ran), then a tool
    call."""
    instances, model = load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model")
    now = time.time()
    instances.store.put(model.Instance(key=KEY, agent="claude-code", kind="session", started=now, last=now,
                                       pid=os.getppid(), folder="project-a"), flush=True)
    for count, action in enumerate((model.Action(ts=now, kind="prompt", what="a prompt", text=text),
                                    model.Action(ts=now + 1, kind="pre_tool", tool="Bash", what="ls")), 1):
        instances.store.append_action(KEY, action, count)


def _entries():
    return load_blackbox("agent_hooks.instances").store.timeline(KEY)


def test_there_is_no_second_read_of_the_state(v1):
    assert v1.client.get("/api/v1/settings/prompt-text", headers=_owner(v1)).status_code == 404
    assert "settings.prompt_text" not in {route.operation for route in load_blackbox("engine.contract").ROUTES}


def test_deleting_removes_every_kept_text_and_leaves_the_entries_findings_and_audit_trail(v1):
    audit = load_blackbox("audit")
    _timeline()
    audit.record(event="pre_tool_call", detail={"session_id": "s1", "tool_name": "terminal", "tool_call_id": "t1"},
                 findings=[{"identifier": "ioc:domain:evil.example", "category": "ioc", "severity": "high",
                            "title": "a listed domain"}])
    findings, trail = audit.count_findings(), audit.count_audit()
    answer = v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1))
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"deleted": 1}                                     # only what it did
    dashboard = v1.client.get("/api/agent-instances/prompt-text", headers={"X-Blackbox-Token": v1.token}).json()
    assert dashboard["stored"] == 0 and dashboard["statement"] == "Prompt text: not recorded."
    assert [entry.kind for entry in _entries()] == ["prompt", "pre_tool"]      # the entries stay …
    assert not any(entry.text for entry in _entries())                         # … without their text
    assert (audit.count_findings(), audit.count_audit()) == (findings, trail + 1)   # stay, plus the delete's own row
    assert SECRET not in answer.text
    again = v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1))
    assert again.status_code == 200 and again.json()["deleted"] == 0


def _deletion_rows():
    """The audit rows the deletes wrote, as the log holds them."""
    log = load_blackbox("audit.log_store")._home() / "audit.jsonl"
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()] if log.exists() else []
    return [row for row in rows if row.get("event") == "prompt_text_deleted"]


def _no_kept_text_in(rows):
    shown = json.dumps(rows)
    assert SECRET not in shown and "zebra-quartz" not in shown and KEPT not in shown


def test_a_v1_delete_writes_one_audit_row_with_the_count_and_no_text(v1):
    _timeline()
    before = time.time()
    assert v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1)).json() == {"deleted": 1}
    (row,) = _deletion_rows()
    assert row["detail"] == {"what": "the kept prompt text was deleted", "entries": 1, "by": "owner-program"}
    assert row["ts"] >= before and row["iso"]
    _no_kept_text_in([row])
    assert v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1)).json() == {"deleted": 0}
    assert [row["detail"]["entries"] for row in _deletion_rows()] == [1, 0]   # nothing to delete: still recorded


def test_the_dashboards_delete_writes_the_same_one_row_by_the_dashboard(v1):
    _timeline()
    gone = v1.client.post("/api/agent-instances/prompt-text/delete", headers={"X-Blackbox-Token": v1.token})
    assert gone.status_code == 200 and gone.json()["deleted"] == 1
    (row,) = _deletion_rows()
    assert row["detail"] == {"what": "the kept prompt text was deleted", "entries": 1, "by": "dashboard"}
    _no_kept_text_in([row])


def test_a_delete_that_names_a_field_is_refused_by_name_and_deletes_nothing(v1):
    _timeline()
    answer = v1.client.post("/api/v1/settings/prompt-text/delete", headers=_owner(v1), json={"older_than": 0})
    assert answer.status_code == 400 and answer.json()["error"]["param"] == "older_than"
    assert any(entry.text for entry in _entries())


def test_an_agent_and_a_program_without_the_owner_key_can_not_delete(v1):
    _timeline()
    as_agent(v1)
    assert v1.client.post("/api/v1/settings/prompt-text/delete").status_code == 403
    v1.caller["asker"] = v1.asker(pid=os.getpid(), program="/usr/bin/claude", signer="", agent="claude-code", read=True)
    assert v1.client.post("/api/v1/settings/prompt-text/delete", headers={"X-Blackbox-Token": v1.bearer}).status_code == 403
    as_plain_program(v1)
    assert v1.client.post("/api/v1/settings/prompt-text/delete").status_code in (401, 403)
    assert any(entry.text for entry in _entries())   # nothing deleted


def _instances(count):
    """*count* instances, started a second apart, each with a kept prompt (secret inside) and a tool call."""
    instances, model = load_blackbox("agent_hooks.instances"), load_blackbox("agent_hooks.instances.model")
    start = time.time() - 3600
    for index in range(count):
        key = f"claude-code:{index:016x}"
        instances.store.put(model.Instance(key=key, agent="claude-code", kind="session", started=start + index,
                                           last=start + index, folder=f"project-{index}"), flush=True)
        for number, action in enumerate((model.Action(ts=start + index, kind="prompt", what="a prompt", text=KEPT),
                                         model.Action(ts=start + index + 0.5, kind="pre_tool", tool="Bash",
                                                      what=f"ls {index}")), 1):
            instances.store.append_action(key, action, number)


def _export(v1, **query):
    answer = v1.client.get("/api/v1/settings/history/export", headers=_owner(v1), params=query)
    assert answer.status_code == 200, answer.text
    return answer.json()


def test_the_export_pages_through_the_dashboards_export_in_its_order_with_its_total(v1):
    _instances(12)
    token = {"X-Blackbox-Token": v1.token}   # the dashboard page's session token
    dashboard = v1.client.post("/api/agent-instances/export", headers=token).json()["instances"]
    first = _export(v1)
    assert first["total"] == 12 and len(first["items"]) == 10 and first["next_cursor"] == "10"   # at most 10 a page
    rest = _export(v1, cursor=first["next_cursor"], limit=50)
    assert rest["next_cursor"] is None and len(rest["items"]) == 2
    exported = first["items"] + rest["items"]
    assert [item["instance"]["id"] for item in exported] == [row["instance"]["key"] for row in dashboard]
    for item, row in zip(exported, dashboard):
        assert [(a["at"], a["kind"], a["what"]) for a in item["actions"]] == [
            (action["ts"], action["kind"], action["what"]) for action in row["actions"]]
        assert all(action["entry_id"] for action in item["actions"])     # each names its kept-prompt read
    assert item["instance"]["project"] == "project-11" and item["instance"]["cwd"] == ""


def test_the_export_carries_no_prompt_text_so_no_secret_in_one_leaks(v1, monkeypatch):
    _instances(2)
    # the switch lets Blackbox's own page read conversation text: v1's export still carries none
    monkeypatch.setattr(load_blackbox("engine.conversation.setting"), "serving", lambda now=None: "this-dashboard")
    body = json.dumps(_export(v1))
    assert SECRET not in body and "zebra-quartz" not in body
    token = {"X-Blackbox-Token": v1.token}   # the dashboard page's session token
    # the dashboard's has it, for its own page while the switch allows (its gate's contracts:
    # test_blackbox_dashboard_agent_instances_conversation_gate)
    assert "zebra-quartz" in v1.client.post("/api/agent-instances/export", headers=token).text


def test_an_agent_and_a_program_without_the_owner_key_can_not_export(v1):
    _instances(1)
    as_agent(v1)
    assert v1.client.get("/api/v1/settings/history/export").status_code == 403
    as_plain_program(v1)
    assert v1.client.get("/api/v1/settings/history/export").status_code in (401, 403)
    assert v1.client.get("/api/v1/settings/history/export", headers=_owner(v1), params={"limit": "x"}).status_code == 400


class _Stub:
    def __init__(self, body):
        self.asked, self.body = [], body

    def request(self, method, path, **request):
        from blackbox.transport import Answer
        self.asked.append((method, path, request.get("body")))
        return Answer(200, json.loads(json.dumps(self.body)))


def test_the_python_client_deletes_and_reads_only_what_it_did():
    from blackbox import models, namespaces
    stub = _Stub({"deleted": 2})
    sessions = namespaces.Sessions(stub)
    done = sessions.delete_prompt_text()
    assert stub.asked == [("POST", "/api/v1/settings/prompt-text/delete", {})]
    assert isinstance(done, models.PromptTextDeleted) and done.deleted == 2
    # the state is read once, beside the delete (agents.sessions.prompt_text, its PromptTextState): never in settings
    assert hasattr(sessions, "prompt_text") and not hasattr(namespaces.Settings(stub), "prompt_text")
    assert models.PromptTextState.__module__.endswith("_models.conversation")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_deletes_and_reads_only_what_it_did():
    script = f"""
      const ns = await import({json.dumps((TS_DIST / 'core.js').as_uri())});
      const asked = [];
      const stub = (body) => ({{ request: async (method, path, options) => {{ asked.push([method, path, options?.body ?? null]);
        return {{ status: 200, body, requestId: "r" }}; }} }});
      const sessions = new ns.Sessions(stub({{ deleted: 2 }}));
      const done = await sessions.deletePromptText();
      console.log(JSON.stringify({{ asked, done, read: typeof new ns.Settings(stub({{}})).promptText }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown["asked"] == [["POST", "/api/v1/settings/prompt-text/delete", {}]]
    assert shown == {**shown, "done": {"deleted": 2}, "read": "undefined"}


_EXPORTED = {"items": [{"instance": {"id": "claude-code:1", "agent": "claude-code", "kind": "session", "status": "ended"},
                        "actions": [{"at": 1.0, "kind": "prompt", "entry_id": "e1"}]}],
             "next_cursor": None, "total": 1}


def test_the_python_client_pages_the_export():
    from blackbox import models, namespaces
    stub = _Stub(_EXPORTED)
    page = namespaces.Sessions(stub).export(limit=5)
    assert stub.asked == [("GET", "/api/v1/settings/history/export", None)] and page.total == 1
    (item,) = page.items
    assert isinstance(item, models.ExportedInstance) and isinstance(item.instance, models.AgentInstance)
    assert item.actions[0].entry_id == "e1"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_pages_the_export():
    script = f"""
      const ns = await import({json.dumps((TS_DIST / 'core.js').as_uri())});
      const asked = [];
      const stub = {{ request: async (method, path, options) => {{ asked.push([method, path, options?.query ?? null]);
        return {{ status: 200, body: {json.dumps(_EXPORTED)}, requestId: "r" }}; }} }};
      const page = await new ns.Sessions(stub).export({{ limit: 5 }});
      console.log(JSON.stringify({{ asked, items: page.items, total: page.total }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=60, check=True).stdout)
    assert shown["asked"] == [["GET", "/api/v1/settings/history/export", {"limit": "5"}]] and shown["total"] == 1
    assert shown["items"][0]["actions"][0]["entry_id"] == "e1"
