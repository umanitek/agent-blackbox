"""A notice says what happened (BB-226, BB-227; plugins/blackbox/notify/wording.py, agent_hooks/protect/runner.py).

* BB-226: the sandbox refused ONE access by a program an agent started; the notice said "Blackbox stopped Claude Code" for
  work that went on. It now says that one access was refused and the agent itself was not stopped, and when macOS named no file, that.
* BB-227: a prompt that NAMES a protected item read "Claude Code did something … Flagged, not stopped" beside the refusal of
  the read itself. It is now said as the prompt it was.
* A place the Linux sandbox could not keep closed is a lost cover, not a refusal: its identifier starts the same way, and
  "one access was refused" was said of a place an agent had open.
* Blackbox's own hook, run inside the sandbox, no longer tries to write Python's cache beside itself: that was most of the
  live round's refusals (65 of 86 in its stored evidence).

Every row is written by the product's own writer and read back by its reader (LES-PENDING-44a153).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox import audit
from plugins.blackbox.kernel import upgrade_window
from plugins.blackbox.notify import wording
from plugins.blackbox.shields import files
from plugins.blackbox.shields.files import protect, refusals
from plugins.blackbox.shields.files import mode as files_mode
from plugins.blackbox.shields.files.sandbox.platform.linux import cover_events

HOOKS = Path(protect.__file__).resolve().parents[2] / "agent_hooks" / "protect"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    refusals._seen.clear()


def _notice():
    [row] = audit.read_findings(limit=1)
    # As the notifier hands it on once the refusal's owner is known (sources._attributed).
    return wording.finding({**row, "framework": "claude-code", "folder": "/Users/a/work/shop"})


def _refused(label: str, path: str = "", host: str = "") -> None:
    event = {"kind": refusals.SANDBOX_REFUSAL, "ts": 1798215976, "program": "2.1.358", "pid": 4242, "refused": label}
    event.update({"path": path} if path else {}, **({"host": host} if host else {}))
    assert refusals.record([event], files_mode.build(enabled=True), now=1798215977.0) == 1


@pytest.mark.parametrize("label, path", [("protected", ""), ("protected", "/Users/a/.hermes/blackbox/x"), ("keychain", ""), ("a-label-of-tomorrow", "")])
def test_one_refused_access_is_never_said_as_the_agent_stopped(label, path):
    _refused(label, path)
    notice = _notice()
    said = f"{notice.title} {notice.body}"
    assert "stopped" not in notice.title and "Stopped by" not in said and "your own rules" not in said, said
    assert "one access" in notice.body and "itself was not stopped" in notice.body and "Claude Code" in notice.title and "shop" in notice.body
    assert ("did not say which file" in notice.body) is (label == "protected" and not path), notice.body
    assert "/Users/a" not in said, "a lock-screen text names no path"


def test_refusals_the_helper_held_back_are_said_as_their_count_and_a_nameless_program_as_that():
    audit.record_for(protect.SANDBOX_AGENT, event="sandbox_deny", findings=[protect.sandbox_held_hit("internet", 312).to_dict()],
                     detail={"decision": "block", "tool_name": "sandbox", "tool_call_id": "sandbox-held:1"})
    [row] = audit.read_findings(limit=1)
    body = wording.finding(row).body
    assert "refused a program in Blackbox's agent sandbox 312 accesses to the internet" in body and "one access" not in body, body


def _lost_covers(home: Path, events: list[dict]) -> dict[str, str]:
    """What each finding of the launcher's *events* is announced as, through the real writer and reader."""
    folder = home / "sandbox" / cover_events.FOLDER
    folder.mkdir(parents=True)
    for number, event in enumerate(events):
        (folder / f"{number}.json").write_text(json.dumps(event), encoding="utf-8")
    assert cover_events.collect(home / "sandbox") == len(events)
    said = {}
    for row in audit.read_findings(limit=50):
        notice = wording.finding(row)
        said[row["identifier"]] = f"{notice.title}. {notice.body}"
        assert row["title"] in notice.body, notice.body
    return said


def test_a_place_the_sandbox_could_not_keep_closed_is_never_said_as_a_refusal(tmp_path):
    fixture = HOOKS.parents[1] / "helper/src/platform/linux/fixtures/cover_events.json"   # what the launcher writes
    events = json.loads(fixture.read_text(encoding="utf-8"))
    saved = {**events[0], "place": "/home/me/.ssh/id_x", "cover": "hidden"}
    said = _lost_covers(tmp_path / "bb", [*events, {**saved, "content": "changed"}, {**saved, "content": "could-not-tell"}])
    ids = {getattr(cover_events, name) for name in cover_events.__all__ if name.endswith("_ID")}
    assert set(said) == ids == set(wording.LOST_COVER), "every lost cover has words of its own"
    for text in said.values():
        assert "refused" not in text and "Flagged" not in text and "dangerous command" not in text and "/home/me" not in text and "~/" not in text, text
    assert "has a protected place open" in said[cover_events.OPENED_ID] and "runs with a place open" in said[cover_events.LEFT_OPEN_ID]
    assert "was stopped" in said[cover_events.STOPPED_ID] and "was not started" in said[cover_events.NOT_STARTED_ID]


def test_a_refusal_of_a_protected_item_is_still_said_as_a_stop(tmp_path):
    item = tmp_path / "Taxes"
    item.mkdir()
    audit.record_for("claude-code", event="sandbox_deny", findings=[protect.sandbox_hit(str(item), str(item / "a.pdf"), "cat").to_dict()],
                     detail={"decision": "block", "tool_name": "cat", "tool_call_id": "sandbox:1"})
    assert _notice().title == "Blackbox stopped Claude Code"


def test_a_prompt_that_names_a_protected_item_is_said_as_the_prompt(tmp_path):
    item = tmp_path / "Taxes"
    item.mkdir()
    found = files.protect.prompt_check(f"cat {item}/2025.pdf", files_mode.build(enabled=True, protected=(str(item),)))
    assert [each.identifier for each in found] == [protect.MENTION_ID]
    audit.record_for("claude-code", event="pre_api_request", findings=[found[0].to_dict()], detail={"tool_name": ""})
    notice = _notice()
    said = f"{notice.title} {notice.body}"
    assert "prompt" in notice.title and "not stopped" not in said and "did something" not in said and "Taxes" not in said, said
    assert "refuses" in notice.body


@pytest.mark.parametrize("inside", [True, False])
def test_the_hook_writes_no_python_cache_from_inside_the_sandbox(tmp_path, inside):
    folder = tmp_path / "agent-hooks"
    shutil.copytree(HOOKS, folder, ignore=shutil.ignore_patterns("__pycache__", "platform"))
    shutil.copy(upgrade_window.__file__, folder / "upgrade_window.py")   # as installed: the runner's first import
    folder.chmod(0o555 if inside else 0o755)   # what a process inside the sandbox meets: the hook's folder is closed to writes
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    subprocess.run([sys.executable, "-I", "-S", str(folder / "runner.py"), "claude-code", "session_start", "http://127.0.0.1:9"],
                   input=b"{}", capture_output=True, timeout=60, check=False, env=env)
    assert (folder / "__pycache__").exists() is not inside, os.listdir(folder)
