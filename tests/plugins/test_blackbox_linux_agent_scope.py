"""Which Blackbox agent sandbox a process was born in, read from its cgroup: a signal that survives
detaching (Linux; for the engine lead's pairing check, automation-browsers).

A real browser an agent starts DETACHED (setsid, a double fork, nohup) has no agent in its
ancestry, so the pairing check could not tie it to the agent. On Linux every sandboxed agent runs
in its own cgroup scope (``blackbox-agent-<digest>-<id>.scope``). A child stays in its parent's
cgroup through every fork and setsid, and inside the sandbox ``/sys/fs/cgroup`` is mounted
read-only and the person's systemd bus is masked, so the agent can not move the child out (LES-154:
the handle is out of the judged process's reach). ``agent_scope(pid)`` answers that scope's name,
"" for a process in none, None when its cgroup can not be read. In-process: a fake /proc.
"""

from __future__ import annotations

from plugins.blackbox.agent_hooks.observe.platform import linux as linux_platform

SCOPE = "blackbox-agent-0123456789ab-1f.scope"
AGENT_CGROUP = f"0::/user.slice/user-1000.slice/user@1000.service/blackbox.slice/blackbox-agents.slice/{SCOPE}\n"


def _proc(tmp_path, pid: int, cgroup: str | None):
    folder = tmp_path / str(pid)
    folder.mkdir()
    if cgroup is not None:
        (folder / "cgroup").write_text(cgroup, encoding="utf-8")
    return str(tmp_path)


def test_a_detached_browser_in_an_agents_scope_names_that_scope(tmp_path):
    assert linux_platform.agent_scope(4321, _proc(tmp_path, 4321, AGENT_CGROUP)) == SCOPE


def test_a_browser_the_person_started_is_in_no_agent_scope(tmp_path):
    app = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope\n"
    assert linux_platform.agent_scope(4321, _proc(tmp_path, 4321, app)) == ""


def test_a_name_that_only_looks_like_a_scope_is_not_one(tmp_path):
    forged = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/blackbox-agent-zz.scope\n"
    assert linux_platform.agent_scope(4321, _proc(tmp_path, 4321, forged)) == ""


def test_an_unreadable_cgroup_is_could_not_tell(tmp_path):
    assert linux_platform.agent_scope(4321, _proc(tmp_path, 4321, None)) is None
