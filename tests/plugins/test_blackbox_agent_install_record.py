"""BB-074, the cause (M4 re-run with c25e977fdc on a SIP-on VM): ``"claude-code's program
/Users/admin/m5/node/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe is not its own install"``.
Claude Code was an npm global under Node's official tarball unpacked at ``~/m5/node`` — no version manager, no
known prefix — so DEC-144's condition 4 refused every real event. Any Node outside the listed places (a tarball,
a custom prefix) hits it.

Contract: "its own install" is decided from what Blackbox RECORDED for that agent — the person's command
(``~/.local/bin/claude`` …) followed to its real file, and the npm package folder above it whose ``package.json``
names the agent's package — never from a list of Node locations alone. The first install is recorded when none
is (as an interpreter's hash is), the person's Protect re-trusts, and the hook watch keeps the record and adds
nothing; a different program, or a look-alike package Blackbox did not record, is still refused; and the
recorded install joins the guarded hook-caller places (an agent may not rewrite the code that runs the hooks).
"""

from __future__ import annotations

import json
import os

import pytest

from plugins.blackbox import agent_hooks
from plugins.blackbox.kernel import agent_hosts

PACKAGE = "@anthropic-ai/claude-code"


@pytest.fixture
def tarball(tmp_path, monkeypatch):
    """The layout: ~/m5/node (Node's tarball), the package's bin/claude.exe, ~/m5/node/bin/claude and
    ~/.local/bin/claude linked to it; PATH as the person's."""
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".blackbox"))
    package = home / "m5" / "node" / "lib" / "node_modules" / "@anthropic-ai" / "claude-code"
    (package / "bin").mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": PACKAGE, "version": "2.1.346"}), encoding="utf-8")
    program = package / "bin" / "claude.exe"
    program.write_text("#!/bin/sh\n", encoding="utf-8")
    program.chmod(0o755)
    (home / "m5" / "node" / "bin").mkdir(parents=True)
    (home / "m5" / "node" / "bin" / "claude").symlink_to("../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe")
    (home / ".local" / "bin").mkdir(parents=True)
    (home / ".local" / "bin" / "claude").symlink_to(home / "m5" / "node" / "bin" / "claude")
    monkeypatch.setenv("PATH", f"{home / '.local' / 'bin'}:/usr/bin:/bin")
    return home, program


def _forged(home, name="x"):
    """A look-alike package elsewhere: the same name in its package.json, a program of the agent's own."""
    package = home / name / "node_modules" / "@anthropic-ai" / "claude-code"
    (package / "bin").mkdir(parents=True)
    (package / "package.json").write_text(json.dumps({"name": PACKAGE}), encoding="utf-8")
    fake = package / "bin" / "claude.exe"
    fake.write_text("#!/bin/sh\n", encoding="utf-8")
    fake.chmod(0o755)
    return fake


def test_the_tarball_install_is_claude_codes_own_once_recorded(tarball):
    home, program = tarball
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)   # the installer's attach: the first recording
    assert agent_hosts.is_agents_program(str(program), home, "claude-code")


def test_another_program_in_the_same_node_is_not_claude_code(tarball):
    home, _ = tarball
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)
    node = home / "m5" / "node" / "bin" / "node"
    node.write_text("#!/bin/sh\n", encoding="utf-8")
    assert not agent_hosts.is_agents_program(str(node), home, "claude-code")


def test_a_look_alike_package_blackbox_did_not_record_is_refused(tarball):
    home, _ = tarball
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)
    assert not agent_hosts.is_agents_program(str(_forged(home)), home, "claude-code")


def test_the_hook_watch_never_records_a_new_install(tarball, monkeypatch):
    home, _ = tarball
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)
    fake = _forged(home, "planted")
    monkeypatch.setenv("PATH", f"{fake.parent}:{os.environ['PATH']}")
    (fake.parent / "claude").symlink_to(fake)
    agent_hooks._write_judge_here()   # the hook watch's rewrite
    assert not agent_hosts.is_agents_program(str(fake), home, "claude-code")


def test_the_recorded_install_is_a_guarded_hook_caller_place(tarball):
    home, program = tarball
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)
    places = agent_hosts.hook_callers(home, home / ".hermes")
    assert str(program.parent.parent) in places


# -- review of 66eee235f7: the trust-on-first-use window is ONE person-run moment -------------------------
# to_record ran inside every periodic hook-watch look and recorded every PATH candidate: a fake package planted
# first on PATH before the first recording was recorded beside the real one, and an agent never recorded (codex)
# got a planted fake at the next look.


def _plant_first_on_path(home, monkeypatch, command="claude", name="planted"):
    fake = _forged(home, name)
    (fake.parent / command).symlink_to(fake)
    monkeypatch.setenv("PATH", f"{fake.parent}:{os.environ['PATH']}")
    return fake


def test_the_periodic_look_records_nothing(tarball):
    home, program = tarball
    agent_hooks._write_judge_here()   # the hook watch's look (keep_hooks): never a recording
    assert not agent_hosts.is_agents_program(str(program), home, "claude-code")
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)   # the person's attach
    assert agent_hosts.is_agents_program(str(program), home, "claude-code")


def test_one_install_per_agent_the_one_the_persons_command_reaches_first(tarball, monkeypatch):
    home, program = tarball
    fake = _plant_first_on_path(home, monkeypatch)   # planted before the first recording, later on the person's resolution
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)
    assert agent_hosts.is_agents_program(str(program), home, "claude-code")   # ~/.local/bin (guarded) resolves first
    assert not agent_hosts.is_agents_program(str(fake), home, "claude-code")
    assert len(agent_hosts.agent_installs.recorded()["claude-code"]) == 1


def test_an_agent_with_nothing_found_is_recorded_as_nothing_and_stays_closed(tarball, monkeypatch):
    home, _ = tarball
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)   # codex is not installed: recorded as nothing
    assert agent_hosts.agent_installs.recorded()["codex"] == ()
    fake = _plant_first_on_path(home, monkeypatch, command="codex", name="codex-plant")
    agent_hooks._write_judge_here()
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)   # even a later attach keeps an agent's first recording
    assert not agent_hosts.is_agents_program(str(fake), home, "codex")


def test_the_persons_protect_records_afresh(tarball, monkeypatch):
    home, _ = tarball
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)
    moved = _forged(home, "moved")   # the person reinstalled Claude Code elsewhere and pointed their command at it
    (home / ".local" / "bin" / "claude").unlink()
    (home / ".local" / "bin" / "claude").symlink_to(moved)
    agent_hosts.agent_installs.record(agent_hosts.HOSTS, retrust=True)
    assert agent_hosts.is_agents_program(str(moved), home, "claude-code")


def test_the_refusal_reason_names_parent_programs_never_their_arguments(monkeypatch):
    from plugins.blackbox.agent_hooks import observe
    from plugins.blackbox.agent_hooks.observe import sender as sender_module
    chain = [(30, 20, 0.0, "python3 -I -S runner.py", "/py"), (20, 10, 0.0, "bash -c 'curl -H \"Authorization: Bearer s3cr3t\" x'", "/bin/bash"),
             (10, 1, 0.0, "login -pf someone", "/usr/bin/login")]
    monkeypatch.setattr(observe, "checked_chain", lambda *a, **k: (chain, ""))
    said = observe.why_not_sent_by_runner(sender_module.Sender(1, 2), 30, 20, "claude-code")
    assert "s3cr3t" not in said and "Authorization" not in said and "bash" in said


# -- review of 3e8c41de49 (Medium): Protect of ONE agent re-trusts only that agent, from the command the ------
# person's attach resolved — never the PATH of the process running it (the dashboard's may differ from the shell's).


def test_protecting_one_agent_never_re_records_another(tarball, monkeypatch):
    home, program = tarball
    (home / ".local" / "bin" / "claude").unlink()   # the person's command lives on their shell PATH only
    monkeypatch.setenv("PATH", f"{home / 'm5' / 'node' / 'bin'}:/usr/bin:/bin")
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)              # the person's attach
    fake = _plant_first_on_path(home, monkeypatch)                     # a fake claude first on PATH afterwards
    agent_hooks.set_protection("codex", True)                          # the person protects Codex
    assert agent_hosts.is_agents_program(str(program), home, "claude-code")
    assert not agent_hosts.is_agents_program(str(fake), home, "claude-code")


def test_protect_re_resolves_the_command_attach_recorded_not_the_running_processes_path(tarball, monkeypatch):
    home, program = tarball
    (home / ".local" / "bin" / "claude").unlink()   # the person's command lives on their shell PATH only
    monkeypatch.setenv("PATH", f"{home / 'm5' / 'node' / 'bin'}:/usr/bin:/bin")
    agent_hosts.agent_installs.record(agent_hosts.HOSTS)              # attach, in the person's shell
    assert agent_hosts.is_agents_program(str(program), home, "claude-code")
    fake = _forged(home, "dashboard-path")
    (fake.parent / "claude").symlink_to(fake)
    monkeypatch.setenv("PATH", f"{fake.parent}:/usr/bin:/bin")        # the process running Protect: another PATH
    agent_hooks.set_protection("claude-code", True)
    assert agent_hosts.is_agents_program(str(program), home, "claude-code")
    assert not agent_hosts.is_agents_program(str(fake), home, "claude-code")
