"""``AgentProcess`` says apart whether the process exists and whether an agent's session owns its pid.

``agents.process`` answered one ``found``, true when the process exists OR an agent's session claims the pid. A
program reading it could not tell a live process no agent owns from a pid an agent's session still names after the
process ended (the contract review of the engine SDK). Decided: two fields, and ``found`` kept as their "either" for
callers written against it (inside v1 the contract only grows).

Contracts (the engine's ``instances.process``, which the v1 route answers):
* ``exists``: the process is running now (its facts were read); ``owned``: an agent's session owns the pid;
* a live process no session owns is exists and not owned; a pid a session names, whose process is gone, is owned and
  not exists; ``found`` is either;
* both clients' records carry ``exists`` and ``owned`` (False when left out).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from _node_check import node

from plugins.blackbox import agent_hooks
from plugins.blackbox.engine import instances

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk"
#: A pid no process is running as (inside every OS's range, far above what a test machine hands out).
GONE_PID = 4_194_000


def _owner(pid: int) -> SimpleNamespace:
    return SimpleNamespace(agent="claude-code", instance="claude-code:s1", sub_agent="", pid=pid, folder="/work")


def test_a_live_process_no_session_owns_exists_and_is_not_owned(monkeypatch):
    monkeypatch.setattr(agent_hooks.owners, "of_pid", lambda pid: None)
    process = instances.process(os.getpid())
    assert (process.exists, process.owned, process.found) == (True, False, True)


def test_a_pid_a_session_names_whose_process_is_gone_is_owned_and_does_not_exist(monkeypatch):
    monkeypatch.setattr(agent_hooks.owners, "of_pid", _owner)
    process = instances.process(GONE_PID)
    assert (process.exists, process.owned, process.found) == (False, True, True)
    assert process.agent == "claude-code" and process.path == ""


def test_both_clients_records_carry_exists_and_owned():
    """Each client knows the two fields: given as the engine sends them, and their default (False) when left out."""
    if str(SDK / "python") not in sys.path:
        sys.path.insert(0, str(SDK / "python"))
    from blackbox import models
    decoded = models.AgentProcess.from_json({"pid": 7, "found": True, "exists": False, "owned": True})
    assert (decoded.exists, decoded.owned) == (False, True)
    assert (models.AgentProcess.from_json({"pid": 7}).exists, models.AgentProcess.from_json({"pid": 7}).owned) == (False, False)
    decode = json.dumps((SDK / "typescript" / "dist" / "generated" / "decode.js").as_uri())
    script = (f"const {{ decodeAgentProcess }} = await import({decode}); const a = decodeAgentProcess({{ pid: 7, exists: true, "
              f"owned: false }}); const b = decodeAgentProcess({{ pid: 7 }}); "
              f"console.log(JSON.stringify([a.exists, a.owned, b.exists ?? null, b.owned ?? null]));")
    done = subprocess.run([node(), "--input-type=module", "-e", script], capture_output=True, text=True, timeout=60, check=True)
    assert json.loads(done.stdout) == [True, False, False, False]
