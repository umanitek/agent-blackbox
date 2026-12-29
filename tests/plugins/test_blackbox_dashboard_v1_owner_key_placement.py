"""Where the owner key's caller is placed (the security review's HIGH on S1, ``dashboard.v1_routes.scope``).

S1 downgrades the owner bearer used from an AI agent's process to that AGENT and records a HIGH finding. It looked
only for the agent among the asker's parents, which a double fork, nohup, ``launchctl submit``, ``open``/``osascript``
through Terminal or ``systemd-run`` detaches. The contracts:

* an asker inside an AI agent's sandbox scope (Linux: the scope survives setsid, a double fork and nohup) holding the
  bearer is that agent, with S1's HIGH finding;
* an asker whose responsible process (macOS: the app that launched it) descends from an agent is that agent, with the
  HIGH finding;
* the bearer from a caller that can not be placed (no process found, or its parents unread) is UNIDENTIFIED on every
  owner route — never OWNER — and a HIGH finding of its own is recorded;
* the person's own program (a pid, its parents read, no agent signal) keeps OWNER and records nothing.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_plain_program, build_v1

pytestmark = pytest.mark.browser_pairing

SCOPE = "blackbox-agent-0123456789ab-1f.scope"
READ, CHANGE = "/api/v1/findings", "/api/v1/agents/rescan"


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


@pytest.fixture()
def recorded(monkeypatch):
    """Every audit row the requests write, with the agent it is filed under (``framework``: S1's findings name their
    agent through ``audit.record_for``, BB-LINUX-PENDING-ab777a; a Hermes row has none)."""
    rows = []
    audit = load_blackbox("audit")
    monkeypatch.setattr(audit, "record", lambda **kwargs: rows.append({**kwargs, "framework": ""}))
    monkeypatch.setattr(audit, "record_for", lambda framework, **kwargs: rows.append({**kwargs, "framework": framework}))
    return rows


def _owner(v1):
    return {"X-Blackbox-Token": v1.bearer}


def _identifiers(rows):
    return [finding["identifier"] for row in rows for finding in row.get("findings") or ()]


def test_the_bearer_from_inside_an_agents_sandbox_scope_is_that_agent_and_recorded(v1, recorded):
    v1.caller["asker"] = v1.asker(pid=4250, program="/usr/bin/python3", signer="", agent="", read=True, scope=SCOPE)
    change = v1.client.post(CHANGE, json={}, headers=_owner(v1))
    assert change.status_code == 403 and change.json()["error"]["code"] == "agent_cannot_change"
    assert _identifiers(recorded) == ["blackbox-owner-key-from-agent"]
    # a program in Blackbox's agent sandbox: filed as that, never as a program no one could identify
    assert recorded[0]["framework"] == load_blackbox("audit").SANDBOX_RECORDER


def _process_asker(monkeypatch, chains, responsible):
    """``agent_hooks.process_asker`` for pid 4251 with the platform faked: *chains* is each pid's ancestry (a pid
    missing reads as {}, a process gone), *responsible* the process the OS holds responsible for 4251."""
    asker = load_blackbox("agent_hooks.observe.asker")
    observe = load_blackbox("agent_hooks.observe")
    monkeypatch.setattr(observe, "ancestry", lambda pid: chains.get(pid, {}))
    for name, answer in (("responsible_pid", lambda pid: responsible), ("process_path", lambda pid: "/usr/bin/python3"),
                         ("browser_signer", lambda pid: ""), ("process_argv", lambda pid: []),
                         ("process_variable", lambda pid, name: ""), ("process_cwd", lambda pid: "/tmp"),
                         ("agent_scope", lambda pid: "not-supported: no agent sandbox scope here")):
        monkeypatch.setattr(asker.platform, name, answer, raising=False)
    return asker.process_asker(4251)


def _responsible_agent_asker(monkeypatch):
    """A detached program (pid 4251) whose parents are only launchd, while the process macOS holds responsible for
    it (pid 900) was started by Claude Code (pid 880)."""
    proc = load_blackbox("agent_hooks.observe").Proc
    chains = {4251: {4251: proc(4251, 1, 0.0, "/usr/bin/python3 detached.py"), 1: proc(1, 0, 0.0, "/sbin/launchd")},
              900: {900: proc(900, 880, 0.0, "/bin/zsh"), 880: proc(880, 1, 0.0, "/usr/local/bin/claude"),
                    1: proc(1, 0, 0.0, "/sbin/launchd")}}
    return _process_asker(monkeypatch, chains, 900)


def test_the_bearer_from_a_process_an_agents_app_answers_for_is_that_agent_and_recorded(v1, recorded, monkeypatch):
    v1.caller["asker"] = _responsible_agent_asker(monkeypatch)
    change = v1.client.post(CHANGE, json={}, headers=_owner(v1))
    assert change.status_code == 403 and change.json()["error"]["code"] == "agent_cannot_change"
    assert _identifiers(recorded) == ["blackbox-owner-key-from-agent"]
    assert recorded[0]["detail"]["agent"] == "claude-code" and recorded[0]["framework"] == "claude-code"


@pytest.mark.parametrize("pid,read", [(0, True), (0, False), (4245, False)],
                         ids=["no process found", "no process and nothing read", "parents unread"])
def test_the_bearer_from_a_caller_that_can_not_be_placed_reads_nothing_and_is_recorded(v1, recorded, pid, read):
    v1.caller["asker"] = v1.asker(pid=pid, program="/x" if pid else "", signer="", agent="", read=read)
    answer = v1.client.get(READ, headers=_owner(v1))
    assert answer.status_code == 401 and answer.json()["error"]["code"] == "not_authorized"
    assert v1.client.post(CHANGE, json={}, headers=_owner(v1)).status_code == 401
    assert set(_identifiers(recorded)) == {"blackbox-owner-key-from-unplaced-process"}
    assert {row["framework"] for row in recorded if row.get("findings")} == {load_blackbox("audit").UNIDENTIFIED_RECORDER}


def test_the_persons_own_program_keeps_owner_and_records_nothing(v1, recorded):
    as_plain_program(v1)
    assert v1.client.get(READ, headers=_owner(v1)).status_code == 200
    assert v1.client.post(CHANGE, json={}, headers=_owner(v1)).status_code not in (401, 403)
    assert _identifiers(recorded) == []


def test_the_bearer_from_a_process_gone_before_its_parents_were_read_is_not_owner(v1, recorded, monkeypatch):
    """An ancestry read that came back empty (the process exited between the connection lookup and the read) placed
    nothing: it is no better than one that could not be read."""
    v1.caller["asker"] = _process_asker(monkeypatch, {}, 4251)
    assert v1.client.get(READ, headers=_owner(v1)).status_code == 401
    assert set(_identifiers(recorded)) == {"blackbox-owner-key-from-unplaced-process"}
    assert {row["framework"] for row in recorded if row.get("findings")} == {load_blackbox("audit").UNIDENTIFIED_RECORDER}
