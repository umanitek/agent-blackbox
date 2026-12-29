"""A coding agent's hook never lets a call pass because an upgrade swapped the plugin while the hook was loading it
(``agent_hooks.protect.judge_apart``, ``agent_hooks.protect.asked.verdict_here``).

2026-12-27, a real upgrade on Linux in Block mode: of 1,816 calls on a protected folder one ran. The dashboard had not
answered, the hook's own process was loading the plugin (one to two seconds), and the installer renamed the new folder into
place: half the modules came from the old version, half from the new, the import failed, and the hook took that for a broken
Blackbox and failed open. A plugin is broken only when a second, fresh process can not use it either, and a call that passes
unchecked always says so.

The same night, two more ways through: git switched the checkout in place, so the folder stayed and its files changed; and a
mix that loaded broke while it judged. So what can not be judged while an upgrade is under way (``kernel.upgrade_window``)
is never let through, whatever the cause: by the hook, by the runtime that asks, by the hook launcher, or by Hermes's hook.

The installed runner's own files run here, each in a process of its own, on a stand-in plugin that is really swapped.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from _blackbox_loader import load_blackbox
from _blackbox_long_installed import STILL_SECONDS, long_installed

from plugins.blackbox import agent_hooks
from plugins.blackbox.agent_hooks import launcher
from plugins.blackbox.agent_hooks.protect import identity, judge_apart, judge_here, runner, spool
from plugins.blackbox.kernel import upgrade_window
from tests.waiting import wait_until

DOWN = "http://127.0.0.1:9"   # nothing listens on the discard port
CALL = {"session_id": "s", "cwd": "/tmp", "tool_name": "Bash", "tool_input": {"command": "cat plan.txt"}}
UNCHECKED = b"this was not checked"

#: Every version leaves a line per load; REFUSES is a whole plugin, as both of the runner's judgements ask it.
LOADED = '''
import contextlib, os, threading, types
from pathlib import Path
with open(os.environ["LOADS"], "a", encoding="utf-8") as loads:
    loads.write("load\\n")
def swapped():
    """Tell the test this load is under way, and go on once the folder holds the new version."""
    Path(os.environ["LOADING"]).touch()
    while not Path(__file__).with_name("new_version").exists():
        threading.Event().wait(0.01)
'''
REFUSES = LOADED + '''
one_entry_read = one_snapshot = contextlib.nullcontext
action_context = types.SimpleNamespace(judging_here=contextlib.nullcontext)
guard = types.SimpleNamespace(PLAIN_CALL=("terminal", {}), refused_unjudged=lambda *a: None,
                              caller_verdict=lambda *a, **k: {"decision": "block", "message": "refused by the new version"})
def judge(body):
    return {"decision": "block", "message": "refused by the new version"}, None
'''
#: The old version, whose import (or whose judgement, when it is loaded) reaches a module the new version no longer has.
SWAPPED = {"while loading": LOADED + "swapped()\nfrom . import only_in_the_old_version\n",
           "while judging": REFUSES + '''
def judge(body, *a, **k):
    swapped()
    from . import only_in_the_old_version
guard.caller_verdict = judge
''',
           # Each check is isolated: one whose late import fails is skipped, and the rest answer "allow".
           "while judging, a check skipped": REFUSES + '''
def judge(body, *a, **k):
    swapped()
    answer = {"decision": "allow", "message": ""}
    return answer if a or k else (answer, None)
guard.caller_verdict = judge
'''}
BROKEN = {"it does not load": LOADED + "raise ImportError('broken install')\n",
          "it judges nothing": REFUSES + "def judge(body, *a, **k):\n    raise RuntimeError('broken install')\nguard.caller_verdict = judge\n"}
#: Fails the first time; the second load never ends.
THEN_HANGS = LOADED + '''
if len(Path(os.environ["LOADS"]).read_text(encoding="utf-8").split()) == 1:
    raise ImportError("half old, half new")
threading.Event().wait(60)
'''


def _version(folder: Path, events: str, *more: str) -> Path:
    protect = folder / "agent_hooks" / "protect"
    protect.mkdir(parents=True)
    for file in (folder / "agent_hooks" / "__init__.py", protect / "__init__.py", *(protect / name for name in more)):
        file.write_text("", encoding="utf-8")
    (protect / "events.py").write_text(events, encoding="utf-8")
    return folder


class Machine:
    """The runner as Blackbox installs it, naming a stand-in plugin in this test's folder."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.plugin, self.loads = folder, folder / "blackbox", folder / "loads"

    def installed(self, events: str) -> None:
        _version(self.plugin, events, "only_in_the_old_version.py")
        self.runner = Path(agent_hooks.install_runner()).parent
        (self.runner / judge_here.JUDGE_HERE_FILE).write_text(json.dumps(
            {"plugin": str(self.plugin), judge_here.SPOOL_KEY: str(spool.folder()), "blackbox_home": os.environ["BLACKBOX_HOME"]}), encoding="utf-8")

    def long_installed(self) -> None:
        """As on any other day: the files are not new (their change time can not be set back, so the copy is told)."""
        long_installed(self.runner)

    def lock(self, *, age: float = 0.0) -> None:
        folder = Path(os.environ["BLACKBOX_HOME"]) / upgrade_window.LOCK_NAME
        folder.mkdir(parents=True)
        os.utime(folder, (time.time() - age,) * 2)

    def ask(self, file: str, *arguments: str, swap: bool = False) -> tuple[int, bytes, bytes]:
        """Runs the runner's *file* on the call; with *swap*, the installer's two renames while the old version is in use."""
        new = _version(self.folder / "new", REFUSES, "new_version") if swap else None
        call = CALL if file == "runner.py" else {"tool_name": "exec", "args": {"command": "cat plan.txt"}}
        started = subprocess.Popen([sys.executable, "-I", "-S", str(self.runner / file), *arguments], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env={**os.environ, "LOADS": str(self.loads), "LOADING": str(self.folder / "loading")})
        started.stdin.write(json.dumps(call).encode())
        started.stdin.close()
        if new:
            wait_until((self.folder / "loading").exists, timeout=30, what="the old version in use")
            self.plugin.rename(self.folder / "old")
            new.rename(self.plugin)
        out, err = started.stdout.read(), started.stderr.read()
        return started.wait(60), out, err

    def hook(self, *, swap: bool = False) -> tuple[int, bytes, bytes]:
        return self.ask("runner.py", "claude-code", "pre_tool", DOWN, swap=swap)

    def verdict(self, *, swap: bool = False) -> bytes:
        return self.ask("verdict_here.py", str(time.time() + 20), "openclaw", swap=swap)[1]

    def loaded(self) -> int:
        return len(self.loads.read_text(encoding="utf-8").split())


@pytest.fixture
def machine(tmp_path, monkeypatch):
    for name, value in (("HOME", tmp_path), ("BLACKBOX_HOME", tmp_path / "bb"), ("HERMES_HOME", tmp_path / "hermes")):
        monkeypatch.setenv(name, str(value))
    return Machine(tmp_path)


pytestmark = pytest.mark.skipif(os.name != "posix", reason="the runner judges in a process of its own on POSIX only")


@pytest.mark.parametrize("when", SWAPPED)
def test_a_call_judged_while_an_upgrade_swaps_the_plugin_is_judged_by_the_new_one(machine, when):
    machine.installed(SWAPPED[when])
    code, out, err = machine.hook(swap=True)
    assert b"refused by the new version" in out + err and (code == 2 or b"deny" in out), (code, out, err)
    assert UNCHECKED not in err and machine.loaded() == 2


@pytest.mark.parametrize("how", BROKEN)
def test_a_plugin_broken_twice_lets_the_agent_work_and_says_the_call_was_not_checked(machine, how):
    machine.installed(BROKEN[how])
    machine.long_installed()
    machine.lock(age=upgrade_window.LOCK_COUNTS_SECONDS + 60)   # left by an install that was killed: it does not count for ever
    code, out, err = machine.hook()
    assert (code, out) == (0, b"") and UNCHECKED in err, (code, out, err)
    assert machine.loaded() == 2   # never a third: the agent is waiting


def test_a_second_load_that_does_not_end_in_time_refuses_the_call(machine):
    machine.installed(THEN_HANGS)
    code, out, err = machine.hook()
    assert (code == 2 or b"deny" in out) and UNCHECKED not in err, (code, out, err)


@pytest.mark.parametrize("when", SWAPPED)
def test_a_runtime_that_asks_gets_the_new_versions_verdict_too(machine, when):
    machine.installed(SWAPPED[when])
    ready, answer = machine.verdict(swap=True).splitlines()
    assert ready == b"ready" and json.loads(answer)["verdict"]["message"] == "refused by the new version"


def test_a_runtime_that_asks_is_told_of_a_plugin_broken_twice(machine):
    machine.installed(BROKEN["it does not load"])
    machine.long_installed()
    assert machine.verdict() == b"broken\n" and machine.loaded() == 2


def test_a_runtime_that_asks_is_told_of_a_plugin_that_judges_nothing_twice(machine):
    machine.installed(BROKEN["it judges nothing"])
    machine.long_installed()
    ready, answer = machine.verdict().splitlines()
    assert ready == b"ready" and json.loads(answer) == {"broken": "RuntimeError"} and machine.loaded() == 2


SIGNS = ["the installer's lock", "files that just changed"]


@pytest.mark.parametrize("sign", SIGNS)
@pytest.mark.parametrize("how", BROKEN)
def test_what_can_not_be_judged_while_an_upgrade_is_under_way_is_refused(machine, how, sign):
    machine.installed(BROKEN[how])
    if sign == SIGNS[0]:
        machine.long_installed()
        machine.lock()
    code, out, err = machine.hook()
    assert (code == 2 or b"deny" in out) and b"being updated" in out + err and UNCHECKED not in err, (code, out, err)
    assert machine.verdict() == b"ready\n"   # and nothing more: the asker refuses the call


def test_a_checkout_switched_in_place_is_judged_once_it_is_whole(machine):
    """git leaves the folder and rewrites its files, one after another; a load that meets it is half old, half new."""
    machine.installed(REFUSES)
    (machine.plugin / "agent_hooks" / "protect" / "events.py").write_text("from . import written_last\n" + REFUSES, encoding="utf-8")

    def git() -> None:
        for turn in range(6):
            (machine.plugin / f"module_{turn}.py").write_text("", encoding="utf-8")
            threading.Event().wait(0.2)   # health: allow HX013 -- git's own pace is what is tested: files changing one after another
        (machine.plugin / "agent_hooks" / "protect" / "written_last.py").write_text("", encoding="utf-8")
    writer = threading.Thread(target=git)
    writer.start()
    code, out, err = machine.hook()
    writer.join()
    assert b"refused by the new version" in out + err and machine.loaded() == 1, (code, out, err)


#: A library outside the plugin's folder, as the installer's own environment holds: replaced while the plugin judges with it.
WITH_A_LIBRARY = REFUSES + """
import a_library
def judge(body, *a, **k):
    if a_library.NEW:
        answer = {"decision": "block", "message": "refused by the new version"}
    else:
        Path(os.environ["LOADING"]).touch()
        while "True" not in Path(a_library.__file__).read_text(encoding="utf-8"):
            threading.Event().wait(0.01)
        answer = {"decision": "allow", "message": ""}   # the check that needed the new library was skipped
    return answer if a or k else (answer, None)
guard.caller_verdict = judge
"""


@pytest.mark.parametrize("asked", ["the hook", "the runtime that asks"])
def test_an_answer_does_not_count_when_a_library_outside_the_plugin_was_replaced_meanwhile(machine, asked):
    machine.installed(WITH_A_LIBRARY)
    machine.long_installed()   # and no lock: only the judgement itself can see it
    library = machine.folder / "library" / "a_library.py"
    library.parent.mkdir()
    library.write_text("NEW = False\n", encoding="utf-8")
    wait_until(lambda: time.time() - library.stat().st_ctime > 2 * STILL_SECONDS, timeout=30, what="the library left alone since it was installed")
    where = machine.runner / judge_here.JUDGE_HERE_FILE
    where.write_text(json.dumps({**json.loads(where.read_text(encoding="utf-8")), judge_here.LIBRARY_KEY: [str(library.parent)]}), encoding="utf-8")

    def upgrade() -> None:
        wait_until((machine.folder / "loading").exists, timeout=30, what="the old library in use")
        library.write_text("NEW = True   # longer, so no cached copy of the old one is taken for it\n", encoding="utf-8")
    writer = threading.Thread(target=upgrade)
    writer.start()
    said = machine.hook()[1] if asked == "the hook" else machine.verdict()
    writer.join()
    # by the new version, or, where the second try comes too soon after the change, as being updated ("ready" alone, to the asker)
    assert b'"deny"' in said if asked == "the hook" else b'"block"' in said or said == b"ready\n", said


#: What the runner of 1.9.2 imports from its siblings.
RUNNER_OF_1_9_2 = """
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from answers import allow_output, deny_output, note_output, post_output, prompt_output
from judge_here import BLOCKING_EVENTS, NOT_READ, TIMEOUT_SECONDS, Verdict, answer_in_time, ask, keep, payload_limit_bytes
from identity import AGENT_TURN_MARKS, MODEL_EVENTS, identity, inside_sandbox, protection_stopped, transcript_model, workspace
from judge_apart import UNFRAMED, again, framed, possible, process_age
from tool_shapes import READ_MANY_NAMES, cline_tool, edit_shape, first, many_read, parsed_json, patch_text, plain_body
"""


def test_the_runner_of_1_9_2_works_beside_the_new_files_and_is_replaced_last(machine, monkeypatch):
    machine.installed(REFUSES)
    (machine.runner / "runner.py").write_text(RUNNER_OF_1_9_2, encoding="utf-8")
    code, _out, err = machine.hook()
    assert code == 0, err
    for name in (*agent_hooks.RUNNER_FILES, identity.LOOKUP_FILE):
        (machine.runner / name).unlink(missing_ok=True)
    written = []
    monkeypatch.setattr(agent_hooks, "atomic_write", lambda path, *_a, **_k: written.append(path.name))
    monkeypatch.setattr(agent_hooks, "narrow_mode", lambda *_a, **_k: None)
    agent_hooks.install_runner()
    names = [name for name in written if name.endswith(".py")]
    assert names[-1] == "runner.py" and set(names) >= set(agent_hooks.RUNNER_FILES)


def test_a_lock_counts_past_its_limit_only_while_the_install_that_made_it_runs(machine, monkeypatch):
    """Review of 2026-12-28: a killed install leaves its lock, and another program gets its process id sooner or later: with
    Blackbox broken as well, every tool call was then refused with no end."""
    machine.lock()
    home, lock = os.environ["BLACKBOX_HOME"], Path(os.environ["BLACKBOX_HOME"]) / upgrade_window.LOCK_NAME
    now, limit = time.time(), upgrade_window.LOCK_COUNTS_SECONDS
    ended = subprocess.Popen([sys.executable, "-c", ""])
    ended.wait(30)

    def counts(holder: int, later: float) -> bool:
        (lock / "pid").write_text(f"{holder}\n", encoding="utf-8")
        os.utime(lock, (now - later,) * 2)
        return upgrade_window.under_way(home)
    assert not counts(ended.pid, limit + 60)
    # This process started after a lock that old was made: it only has the install's number.
    assert not counts(os.getpid(), 40 * limit)
    assert counts(os.getpid(), limit - 60)   # within the limit nobody is asked
    # The install itself: older than its lock, here a lock made now and looked at once the limit is over.
    monkeypatch.setattr(upgrade_window, "LOCK_COUNTS_SECONDS", -1.0)
    assert counts(os.getpid(), 0.0)
    monkeypatch.setattr(upgrade_window, "_started", lambda pid: None)   # its start can not be read (a sandbox)
    assert not counts(os.getpid(), 0.0)


def test_a_harmless_call_right_after_the_hook_files_were_written_is_not_refused(machine):
    machine.installed(REFUSES.replace('"decision": "block"', '"decision": "allow"'))
    code, out, err = machine.hook()
    assert (code, out) == (0, b"") and b"being updated" not in err and machine.loaded() == 1, (code, out, err)


def _runner_half_replaced(machine) -> Path:
    machine.installed(REFUSES)
    sibling = machine.runner / "tool_shapes.py"
    sibling.rename(machine.folder / "whole.py")
    sibling.write_text("", encoding="utf-8")   # an older version, without the names the new runner imports
    return sibling


def test_a_runner_whose_files_are_being_replaced_starts_again(machine):
    sibling = _runner_half_replaced(machine)
    late = threading.Timer(0.6, lambda: (machine.folder / "whole.py").replace(sibling))
    late.start()
    code, out, err = machine.hook()
    late.join()
    assert b"refused by the new version" in out + err, (code, out, err)


def test_a_runner_whose_files_never_fit_together_refuses_only_while_they_are_new(machine):
    _runner_half_replaced(machine)
    code, out, err = machine.hook()
    assert b"deny" in out and b"being updated" in err, (code, out, err)
    machine.long_installed()
    code, out, err = machine.hook()
    assert code == 1 and not out and b"ImportError" in err, (code, out, err)


@pytest.mark.parametrize("answers_too", [False, True], ids=["", "its answers as well"])
@pytest.mark.parametrize("agent, wanted", [("claude-code", 0), ("windsurf", 2)])
def test_that_refusal_reaches_the_agent_once_through_the_launcher_it_really_starts(machine, monkeypatch, agent, wanted, answers_too):
    """2026-12-28: the refusal was not marked as this hook's answer, so the launcher asked the next Python too: two answers in
    a row for Claude Code, and exit 0 for Windsurf, which then ran the call. No installer lock here: git or Hermes updates."""
    _runner_half_replaced(machine)
    if answers_too:
        (machine.runner / "answers.py").write_text("", encoding="utf-8")
        wanted = 2
    monkeypatch.setattr(launcher, "pythons", lambda: [sys.executable, sys.executable])
    done = subprocess.run([str(launcher.write()), str(machine.runner / "runner.py"), agent, "pre_tool", DOWN], input=json.dumps(CALL).encode(),
                          capture_output=True, timeout=60, check=False)
    assert (done.returncode, done.stderr.count(b"being updated")) == (wanted, 1), done
    if wanted == 0:
        assert json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("event, installing, code", [("pre_tool", True, 2), ("pre_tool", False, 0), ("post_tool", True, 0)])
def test_with_every_python_being_replaced_the_launcher_refuses_a_tool_call(machine, monkeypatch, event, installing, code):
    monkeypatch.setattr(launcher, "pythons", lambda: [str(machine.folder / "gone" / "python3")])
    if installing:
        machine.lock()
    done = subprocess.run(["/bin/sh", str(launcher.write()), "runner.py", "claude-code", event, DOWN], input=b"{}", capture_output=True, timeout=30, check=False)
    assert (done.returncode, b"being updated" in done.stderr) == (code, code == 2)


@pytest.mark.parametrize("upgrading", [True, False])
def test_hermes_own_hook_refuses_what_a_mixed_version_can_not_judge(machine, monkeypatch, upgrading):
    """The process of a running Hermes holds the old version while its files are the new one's; nobody judges after it."""
    hooks = load_blackbox("guard.hooks")
    if upgrading:
        machine.lock()
    monkeypatch.setattr(hooks.failure.upgrade_window, "RECENT_SECONDS", 0.0)
    monkeypatch.setattr(hooks.failure, "_upgrade", (0.0, False))

    def mixed(*_args, **_kwargs):
        raise AttributeError("a name the other version does not have")
    monkeypatch.setattr(hooks, "raw_findings", mixed)
    answer = hooks.on_pre_tool_call(tool_name="terminal", args={"command": "cat plan.txt"})
    assert (answer or {}).get("action") == ("block" if upgrading else None)


def test_a_check_that_fails_during_an_upgrade_is_no_empty_answer_and_no_alarm(machine, monkeypatch):
    failure, told = load_blackbox("guard.judgement.failure"), []
    monkeypatch.setattr(failure.audit, "record", lambda **row: told.append(row))
    monkeypatch.setattr(failure.upgrade_window, "RECENT_SECONDS", 0.0)
    monkeypatch.setattr(failure, "_upgrade", (0.0, False))
    failure.check_failed("a check", ImportError("broken install"))
    assert len(told) == 1
    machine.lock()
    monkeypatch.setattr(failure, "_upgrade", (0.0, False))
    with pytest.raises(ImportError):
        failure.check_failed("another check", ImportError("half old, half new"))
    assert not failure.works(lambda: 1 / 0) and len(told) == 1
    failure.broken("the agent's hook", "it crashes on this computer")   # news of its own: always told
    assert len(told) == 2


@pytest.mark.parametrize("judged", [lambda body: ({}, None), lambda body: 1 / 0], ids=["no plugin", "it raises"])
def test_where_no_process_can_be_had_an_unchecked_call_says_so_too(monkeypatch, capsys, judged):
    monkeypatch.setattr(judge_here, "judge_here", judged)
    verdict = judge_apart.judge_on_a_thread("pre_tool", {}, time.time() + 20)
    assert not verdict.answer and UNCHECKED.decode() in capsys.readouterr().err


def test_a_tool_output_the_hook_can_not_read_passes_and_says_so(machine, monkeypatch, capsys):
    monkeypatch.setattr(runner.sys, "stdin", io.TextIOWrapper(io.BytesIO(b"[]")))
    assert runner.main(["runner.py", "claude-code", "post_tool", DOWN]) == 0
    assert UNCHECKED.decode() in capsys.readouterr().err


def test_a_file_written_in_place_counts_as_changed_on_windows_too(monkeypatch):
    """``st_ctime`` is the time a file was MADE there, so one written over in place looked untouched. Elsewhere it is the time of
    the last change, and the modification time, which any program may set, is not asked."""
    now = time.time()
    written, copied = (SimpleNamespace(st_ctime=c, st_mtime=m) for c, m in ((now - 9000, now - 1), (now - 1, now - 9000)))
    ahead = SimpleNamespace(st_ctime=now - 9000, st_mtime=now + 9000)   # a wrong clock: never "just changed" for hours
    monkeypatch.setattr(upgrade_window, "_CTIME_IS_CREATION", True)
    assert [upgrade_window.changed_at(facts) for facts in (written, copied, ahead)] == [now - 1, now - 1, now - 9000]
    monkeypatch.setattr(upgrade_window, "_CTIME_IS_CREATION", False)
    assert [upgrade_window.changed_at(facts) for facts in (written, copied, ahead)] == [now - 9000, now - 1, now - 9000]


def test_every_look_at_a_files_age_asks_for_its_last_change(machine, monkeypatch, tmp_path):
    """The upgrade's sign, the settings file and an emptied file, each on a file made long ago and written over just now."""
    from plugins.blackbox.kernel.bounded_files import person_files
    from plugins.blackbox.kernel.config_values import saved_entry
    real, now = os.stat, time.time()

    def as_on_windows(path, *rest, **options):
        facts = real(path, *rest, **options)
        fields = {name: getattr(facts, name) for name in dir(facts) if name.startswith("st_")}
        return SimpleNamespace(**{**fields, "st_ctime": now - 9000})
    folder, empty = tmp_path / "program", tmp_path / "settings.json"
    folder.mkdir()
    (folder / "a.py").write_text("", encoding="utf-8")
    empty.write_text("", encoding="utf-8")
    monkeypatch.setattr(upgrade_window, "_CTIME_IS_CREATION", True)
    monkeypatch.setattr(os, "stat", as_on_windows)
    assert upgrade_window.changed_since(now - 60, str(folder)) and upgrade_window._changed(str(folder / "a.py"), now - 60)
    assert person_files.maybe_unfinished(empty)
    monkeypatch.setattr(saved_entry, "_last_good", lambda: {"mode": "block"})
    settings = tmp_path / "config.yaml"
    settings.write_text("plugins:\n  enabled: [blackbox]\n", encoding="utf-8")
    assert saved_entry._unfinished(settings, {})
