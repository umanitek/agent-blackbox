"""A developer's own agent on ``/api/v1/check`` (engine SDK P7, server side; ``engine/custom_agents.py``): the label
``custom:<name>`` binds to the program that first used it.

Contracts:
- the owner's first use registers the name to its program; the same program is judged as ``custom:<name>``;
- another program under a bound name is refused 403 ``agent_not_trusted`` and recorded HIGH, until the person
  re-trusts it (``forget``), after which the next owner use binds it again;
- a label is always ``custom:<lowercase name>``: a catalogue id or any other spelling is refused 400;
- an agent's process is judged as its own agent: its label is ignored and it registers nothing;
- an unidentified program may use a name bound to its own program and never registers one;
- an owner whose program could not be named binds nothing (403 ``caller_unverified``);
- T1 (security review): a name binds to the program AND the files its command line names, so another script under the same
  interpreter is not trusted; an interpreter that names no file (``-c``, ``-m``, stdin) or a command line that can
  not be read binds nothing;
- T2 (security review): every USE of a bound name, not only the binding, needs the caller's ancestry read.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1

CHECK = {"tool": "bash", "args": {"command": "ls"}}


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    built = build_v1(tmp_path, monkeypatch)
    built.cmdlines = {}   # pid -> (cmdline, cwd): what the engine reads of the asking process
    monkeypatch.setattr(load_blackbox("engine.custom_agents"), "command_of",
                        lambda pid: built.cmdlines.get(pid, ([], "")))
    judged = []

    def fake(tool_name="", args=None, cwd="", agent="", **_):
        judged.append(agent)
        return {"findings": [], "blocked": [], "decision": "", "message": "", "notes": []}

    monkeypatch.setattr(load_blackbox("guard"), "tool_call_verdict", fake)
    built.judged = judged
    return built


def _from(v1, program, *, owner=True, pid=4243, argv=None, read=True):
    v1.caller["asker"] = v1.asker(pid=pid, program=program, signer="", agent="", read=read)
    v1.cmdlines[pid] = ([program] if argv is None else argv, "/")
    return {"X-Blackbox-Token": v1.bearer} if owner else {}


def _check(v1, headers, label):
    return v1.client.post("/api/v1/check", headers=headers, json={**CHECK, "agent": label})


def test_the_owner_binds_a_name_on_first_use_and_another_program_is_not_trusted(v1):
    custom = load_blackbox("engine.custom_agents")
    audit = load_blackbox("audit")
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200
    assert v1.judged == ["custom:my-bot", "custom:my-bot"]
    other = _check(v1, _from(v1, "/tmp/impostor"), "custom:my-bot")
    assert other.status_code == 403 and other.json()["error"]["code"] == "agent_not_trusted" and len(v1.judged) == 2
    assert any(row.get("identifier") == "blackbox-custom-agent-other-program" for row in audit.read_findings(limit=20))
    assert custom.forget("my-bot") and _check(v1, _from(v1, "/tmp/impostor"), "custom:my-bot").status_code == 200


@pytest.mark.parametrize("label", ["claude-code", "custom:Claude Code", "custom:", "custom:" + "a" * 49, "Custom:bot"])
def test_a_label_is_always_custom_and_a_lowercase_name(v1, label):
    answer = _check(v1, _from(v1, "/opt/bot/run"), label)
    assert answer.status_code == 400 and answer.json()["error"]["code"] == "invalid_request" and v1.judged == []


def test_an_agent_is_judged_as_itself_and_registers_nothing(v1):
    custom = load_blackbox("engine.custom_agents")
    as_agent(v1, "codex")
    assert _check(v1, {}, "custom:my-bot").status_code == 200 and v1.judged == ["codex"]
    assert not (v1.home / custom.FILE).exists()


def test_an_unidentified_program_uses_only_a_name_bound_to_it_and_registers_none(v1):
    refused = _check(v1, _from(v1, "/opt/bot/run", owner=False), "custom:my-bot")
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "agent_not_trusted"
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200   # the owner registers it
    assert _check(v1, _from(v1, "/opt/bot/run", owner=False), "custom:my-bot").status_code == 200
    assert v1.judged == ["custom:my-bot", "custom:my-bot"]


def test_a_program_that_could_not_be_named_binds_nothing(v1):
    custom = load_blackbox("engine.custom_agents")
    answer = _check(v1, _from(v1, "", pid=0), "custom:my-bot")
    assert answer.status_code == 403 and answer.json()["error"]["code"] == "caller_unverified"
    assert not (v1.home / custom.FILE).exists()


def test_t1_a_name_binds_to_the_script_not_only_the_interpreter(v1, tmp_path):
    bot, other = tmp_path / "bot.py", tmp_path / "other.py"
    bot.write_text("print(1)\n", encoding="utf-8")
    other.write_text("print(2)\n", encoding="utf-8")
    python = "/usr/bin/python3"
    assert _check(v1, _from(v1, python, argv=[python, str(bot)]), "custom:my-bot").status_code == 200
    assert _check(v1, _from(v1, python, argv=[python, str(bot), "--fast"]), "custom:my-bot").status_code == 200
    refused = _check(v1, _from(v1, python, argv=[python, str(other)]), "custom:my-bot")
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "agent_not_trusted"
    for argv in ([python, "-c", "print(1)"], [python, "-m", "bot"], [python]):
        answer = _check(v1, _from(v1, python, argv=argv), "custom:other-bot")
        assert answer.status_code == 403 and answer.json()["error"]["code"] == "caller_unverified", argv
    assert _check(v1, _from(v1, python, argv=[]), "custom:third-bot").json()["error"]["code"] == "caller_unverified"


def test_t2_every_use_of_a_bound_name_needs_the_ancestry_read(v1):
    assert _check(v1, _from(v1, "/opt/bot/run"), "custom:my-bot").status_code == 200
    for owner in (True, False):
        answer = _check(v1, _from(v1, "/opt/bot/run", owner=owner, read=False), "custom:my-bot")
        assert answer.status_code == 403 and answer.json()["error"]["code"] == "caller_unverified", owner


def test_t1_the_files_a_command_line_names(tmp_path, monkeypatch):
    custom = load_blackbox("engine.custom_agents")
    (tmp_path / "bot.ts").write_text("x\n", encoding="utf-8")
    launcher = tmp_path / "tsx-cli.mjs"
    launcher.write_text("x\n", encoding="utf-8")
    lines = {1: (["/usr/bin/node", str(launcher), "bot.ts", "--watch"], str(tmp_path)),   # relative to its folder
             2: (["/opt/bot/run", "--port", "80"], "/"),                                   # a program, no files
             3: (["/usr/local/bin/python3.12", "-u", "-c", "print(1)"], "/")}
    monkeypatch.setattr(custom, "command_of", lambda pid: lines.get(pid, ([], "")))
    assert custom.named_files("/usr/bin/node", 1) == (str(launcher.resolve()), str((tmp_path / "bot.ts").resolve()))
    assert custom.named_files("/opt/bot/run", 2) == ()       # a compiled program is told apart by its own path
    assert custom.named_files("/usr/local/bin/python3.12", 3) is None and custom.named_files("/x", 4) is None


def test_re_trusting_a_name_is_held_for_the_person_then_the_next_owner_use_binds_again(v1):
    """``agents.forget`` (the re-trust control): a loosening, judged and held in the one approvals store; once the
    person confirms, the same request forgets the binding once, and another program may then register the name."""
    approvals = load_blackbox("approvals")
    owner = _from(v1, "/opt/bot/run")
    assert v1.client.post("/api/v1/agents/custom:my-bot/forget", headers=owner).status_code == 404   # nothing bound
    assert _check(v1, owner, "custom:my-bot").status_code == 200
    listed = {row["id"]: row for row in v1.client.get("/api/v1/agents", headers=owner).json()["items"]}
    assert listed["custom:my-bot"] == {"id": "custom:my-bot", "name": "my-bot", "installed": True, "protected": False,
                                       "custom": True, "kind": "custom", "folder": "", "reason": ""}
    held = v1.client.post("/api/v1/agents/custom:my-bot/forget", headers=owner)
    assert held.status_code == 428 and "custom:my-bot" in held.json()["approval"]["summary"]
    assert _check(v1, _from(v1, "/tmp/other"), "custom:my-bot").status_code == 403   # still bound while it waits
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    forgotten = v1.client.post("/api/v1/agents/custom:my-bot/forget", headers=_from(v1, "/opt/bot/run"))
    assert forgotten.status_code == 200 and forgotten.json()["custom"] is True
    assert _check(v1, _from(v1, "/tmp/other"), "custom:my-bot").status_code == 200   # the next owner use binds it
    as_agent(v1)
    assert v1.client.post("/api/v1/agents/custom:my-bot/forget").status_code == 403


def test_t3_an_interpreter_told_to_run_code_from_its_arguments_binds_nothing(tmp_path, monkeypatch):
    """Security review T3: ``python3 -c '<code>' /path/bot.py`` names bot.py but runs other code — it must not pass as
    ``python3 bot.py``. With code from the arguments (-c, -m, -e, …, or stdin), nothing binds or matches."""
    custom = load_blackbox("engine.custom_agents")
    bot = tmp_path / "bot.py"
    bot.write_text("x\n", encoding="utf-8")
    lines = {
        1: ["/usr/bin/python3", "-c", "import os", str(bot)], 2: ["/usr/bin/python3", "-Bc", "x", str(bot)],
        3: ["/usr/bin/python3", "-um", "bot", str(bot)], 4: ["/usr/bin/python3", "-", str(bot)],
        5: ["/usr/local/bin/node", "-e", "x", str(bot)], 6: ["/usr/local/bin/node", "--eval=x", str(bot)],
        7: ["/bin/bash", "-c", "x", str(bot)], 8: ["/usr/bin/ruby", "-e", "x", str(bot)],
        9: ["/usr/bin/php", "-r", "x", str(bot)], 10: ["/bin/zsh", "-s", str(bot)],
    }
    monkeypatch.setattr(custom, "command_of", lambda pid: (lines.get(pid, [str(bot)]), str(tmp_path)))
    for pid, argv in lines.items():
        assert custom.named_files(argv[0], pid) is None, argv
    monkeypatch.setattr(custom, "command_of", lambda pid: (["/usr/bin/python3", "-u", "-X", "dev", str(bot)], "/"))
    assert custom.named_files("/usr/bin/python3", 11) == (str(bot.resolve()),)   # options that run no code are fine
