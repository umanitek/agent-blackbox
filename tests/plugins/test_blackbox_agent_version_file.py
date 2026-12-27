"""Claude Code started by its version file is Claude Code (BB-368).

Its installer puts each version at ``~/.local/share/claude/versions/<number>`` and links ``~/.local/bin/claude`` to it. Where that
is a plain file, no part of its real path is named ``claude``: started by it, no process was recognised as the agent, so its
hook events were dropped (no history, no notice) and Block mode never judged a session outside the sandbox.

Contracts: that file is the agent, in that place only; the events of a run started by it are believed, and another
program under that name is not; the helpers it starts from the same file and leaves idle are no unseen sessions, neither as
a HIGH finding nor as a notice; a session under such a helper is named when its own hooks are switched off, once.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox import audit
from plugins.blackbox.agent_hooks import observe, tracking, unguarded
from plugins.blackbox.agent_hooks.instances import store
from plugins.blackbox.agent_hooks.observe import sender as sender_module
from plugins.blackbox.notify import sources

#: Claude Code 2.1.358's background service as a Mac runs it, whole but for the person's folder (BB-423).
SERVICE = 'daemon run --origin transient --spawned-by {"label":"claude","cwd":"/Users/me/site","pid":86415}'


@pytest.fixture
def version_file(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    file = home / ".local" / "share" / "claude" / "versions" / "2.1.358"
    file.parent.mkdir(parents=True)
    file.write_text("#!/bin/sh\n", encoding="utf-8")
    return file


def test_the_version_file_is_the_agent_and_nothing_near_it(version_file, tmp_path):
    assert observe.classify(f"{version_file} -p hi").id == "claude-code"
    link = tmp_path / "current"
    link.symlink_to(version_file)
    assert observe.classify(str(link)).id == "claude-code"
    inside = version_file.parent / "2.1.359" / "rg"   # a tool of a version kept as a folder
    for other in (inside, version_file.parents[1] / "2.1.358", tmp_path / "versions" / "2.1.358", tmp_path / "claude-versions" / "2.1.358"):
        assert observe.classify(str(other)) is None, other


@pytest.mark.parametrize("program, believed", [("version file", True), ("/bin/bash", False)])
def test_its_hook_events_are_believed_and_another_program_under_its_name_is_not(version_file, monkeypatch, program, believed):
    executable = str(version_file) if program == "version file" else program
    chain = [(30, 20, 0.0, "python3 -I -S runner.py", "/py"), (20, 10, 0.0, f"{version_file} -p hi", executable), (10, 1, 0.0, "-zsh", "/bin/zsh")]
    monkeypatch.setattr(observe, "checked_chain", lambda *a, **k: (chain, ""))
    assert observe.sent_by_runner(sender_module.Sender(1, 2), 30, 20, "claude-code") is believed


@pytest.mark.parametrize("words, launch, reported", [
    ("-p hi", "headless", True), ("", "interactive", True), ("--chrome-native-host", "background", False), ("--bg-spare", "background", False),
    ("--bg-pty-host x", "background", False), ("--daemon-worker", "background", False), (SERVICE, "background", False),
    ("daemon", "interactive", True), ("-p daemon run", "headless", True)])
def test_its_idle_helpers_are_not_reported_as_unseen_sessions(version_file, words, launch, reported):
    table = {20: observe.Proc(20, 1, 0.0, f"{version_file} {words}".strip())}
    [run] = observe.running(table)
    assert (run.agent, run.launch) == ("claude-code", launch)
    assert unguarded._reportable({"launch": run.launch, "reason": run.hooks_skipped}) is reported


def test_a_helpers_word_hides_no_run_whose_hooks_are_off(version_file):
    [run] = observe.running({20: observe.Proc(20, 1, 0.0, f"{version_file} --bg-spare --bare")})
    assert unguarded._reportable({"launch": run.launch, "reason": run.hooks_skipped})


@pytest.mark.parametrize("words, told", [("--chrome-native-host", False), ("--bg-spare", False), (SERVICE, False),
                                         ("-p hi", True), ("--bg-spare --bare", True)])
def test_the_notice_and_the_finding_name_the_same_runs(version_file, monkeypatch, words, told):
    """Live on a Mac: 20 s after Chrome started its helper, a notice said Claude Code runs without Blackbox. The finding
    left the helper out; the notice read the same list whole."""
    table: list[str] = []
    store.reset()
    unguarded._reported.clear()
    monkeypatch.setattr(observe.platform, "process_table", lambda: "".join(table))
    monkeypatch.setattr(observe.platform, "process_environment", lambda pid: "")
    monkeypatch.setattr(observe.platform, "process_variable", lambda pid, name: "")
    monkeypatch.setattr(observe.platform, "process_ancestry", lambda pid, limit: None)
    monkeypatch.setattr(observe.platform, "process_cwd", lambda pid: str(version_file.parent))

    def look():
        tracking._seen.update(at=0.0, table={}, running=[], pids=frozenset(), new_profiles=False)
        return [notice.kind for notice in collector.collect() if notice.kind == "unprotected"]
    collector = sources.Collector(read_alerts=list, read_findings=list, read_asks=list)
    assert look() == []
    started = time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(time.time() - 60))
    table.append(f"  601     1 {started}     {version_file} {words}\n")
    assert look() == ["unprotected"] * told
    assert len([row for row in audit.read_findings(limit=50) if row["identifier"] == unguarded.UNGUARDED_ID]) == told
    store.reset()


@pytest.mark.parametrize("off, words, orphan, told", [
    ("", "", False, []), ("project", "", False, [12]), ("", " --bare", False, [11]), ("service", "", False, [10]),
    ("", "", True, []), ("project", "", True, [12]), ("", " --bare", True, [11])])
def test_a_background_session_whose_hooks_are_off_is_named_once(version_file, monkeypatch, tmp_path, off, words, orphan, told):
    """The service runs each session under a helper of its own, or leaves that helper behind when it ends. Silent about the
    helpers, Blackbox would say nothing of a session no hook runs for. Its terminal's helper names the session's words too."""
    folders = {10: tmp_path / "started-in", 11: tmp_path / "started-in", 12: tmp_path / "project"}
    for name, folder in (("service", folders[10]), ("project", folders[12])):
        (folder / ".claude").mkdir(parents=True)
        if off in (name, "service"):   # the service's own session works where the service was started
            (folder / ".claude" / "settings.json").write_text('{"disableAllHooks": true}', encoding="utf-8")
    if off == "service":
        folders[12] = folders[10]
    monkeypatch.setattr(observe.platform, "process_cwd", lambda pid: str(folders[pid]))
    session = f"{version_file} --session-id a{words}"
    table = {10: observe.Proc(10, 1, 0.0, f"{version_file} {SERVICE}"),
             11: observe.Proc(11, 1 if orphan else 10, 0.0, f"claude bg-pty-host --bg-pty-host /tmp/a.sock 133 35 -- {session}"),
             12: observe.Proc(12, 11, 0.0, session)}
    if orphan:
        del table[10]
    assert [run.pid for run in observe.running(table) if unguarded._reportable({"launch": run.launch, "reason": run.hooks_skipped})] == told


def test_an_agent_a_session_starts_is_still_part_of_it(version_file):
    table = {20: observe.Proc(20, 1, 0.0, f"{version_file} -p hi"), 21: observe.Proc(21, 20, 0.0, f"{version_file} --bare -p sub")}
    assert [run.pid for run in observe.running(table)] == [20]


#: Read on a macOS test machine running Claude Code 2.1.358, folders shortened: the service `claude --bg` starts, whose parent is
#: launchd, the helper that holds the next session's terminal, and the spare waiting in it. The helpers name themselves "claude".
LIVE_SERVICE = 'daemon run --origin transient --spawned-by {"label":"claude --bg","cwd":"/Users/me/site","pid":4021}'
LIVE_SOCKETS = "/tmp/cc-daemon-501/a1b2c3d4/spare/0f9e8d7c"


@pytest.mark.parametrize("gone, idle", [((), {10, 11, 12}), ((10,), {11, 12}), ((10, 11), {12})])
def test_the_background_service_as_a_mac_shows_it_is_idle(version_file, gone, idle):
    """Whole, and with the service or its helper ended first: whichever process is left then has launchd as its parent."""
    lines = {10: (1, f"{version_file} {LIVE_SERVICE}"),
             11: (10, f"claude bg-pty-host --bg-pty-host {LIVE_SOCKETS}.pty.sock 200 50 -- {version_file} --bg-spare {LIVE_SOCKETS}.claim.sock"),
             12: (11, f"claude bg-spare --bg-spare {LIVE_SOCKETS}.claim.sock")}
    table = {pid: observe.Proc(pid, 1 if parent in gone else parent, 0.0, command)
             for pid, (parent, command) in lines.items() if pid not in gone}
    runs = observe.running(table)
    assert {run.pid for run in runs} <= idle and all(run.launch == "background" for run in runs) and runs
    assert not [run.pid for run in runs if unguarded._reportable({"launch": run.launch, "reason": run.hooks_skipped})]
