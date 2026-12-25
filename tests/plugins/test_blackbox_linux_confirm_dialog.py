"""The person's confirmation dialog on Linux says Blackbox's own message, not polkit's "run /bin/true".

Live round 2026-12-24 (fresh Ubuntu desktop): the pairing password dialog read "Authentication is needed to run
/bin/true as the super user". polkit takes a dialog's message from the action that names the program pkexec runs, and
``/bin/true`` belongs to polkit's own generic action. The system protection helper now places a no-op beside itself,
``blackbox-confirm`` (a copy of the checked helper that answers 0 and does nothing under that name), and its policy
file names it in Blackbox's own action ``org.blackbox.confirm`` (``helper/src/platform/linux/polkit_action.rs``, its
tests prove the policy, the copy and the binary).

Contracts on the plugin's side:
* ``kernel.admin_prompt.confirm_program`` answers that no-op only when it is a regular file held by root with every
  folder above it (pkexec runs it as root), else ``/bin/true``; never a link, never a copy someone else could change;
* ``approvals.system_prompt`` runs pkexec on exactly what it answers;
* the path is the helper's own sibling (the one the helper's install places), so the two can not drift apart.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from plugins.blackbox.approvals import system_prompt
from plugins.blackbox.kernel import admin_prompt
from plugins.blackbox.kernel.admin_prompt.platform import linux as admin_linux
from plugins.blackbox.kernel.system_helper.platform import linux as helper_linux

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the stand-ins are shell scripts")


def test_the_no_op_is_the_helpers_own_sibling():
    assert Path(admin_linux.CONFIRM_PROGRAM) == helper_linux.BINARY.with_name("blackbox-confirm")


@pytest.mark.parametrize("held, kind, answer", [(True, "file", "placed"), (False, "file", "/bin/true"), (True, "link", "/bin/true"),
                                                (True, "missing", "/bin/true")],
                         ids=["held by root", "not held by root", "a link", "not there"])
def test_the_dialog_runs_the_no_op_only_when_root_holds_it(tmp_path, monkeypatch, held, kind, answer):
    placed = tmp_path / "libexec" / "blackbox-confirm"
    placed.parent.mkdir()
    if kind == "file":
        placed.write_bytes(b"\x7fELF")
    elif kind == "link":
        (tmp_path / "elsewhere").write_bytes(b"\x7fELF")
        os.symlink(tmp_path / "elsewhere", placed)
    monkeypatch.setattr(admin_linux, "CONFIRM_PROGRAM", str(placed))
    monkeypatch.setattr(admin_linux, "held_by_root", lambda path: held)   # the test's files are this user's; the real place is root's
    assert admin_linux.confirm_program() == (str(placed) if answer == "placed" else "/bin/true")


def test_the_dialog_asks_pkexec_to_run_what_the_kernel_names(tmp_path, monkeypatch):
    """Red on 6828f30eb1: the dialog always ran /bin/true, whose dialog says polkit's message."""
    said = tmp_path / "said"
    pkexec = tmp_path / "pkexec"
    pkexec.write_text(f"#!/bin/sh\necho \"$@\" > '{said}'\nexit 0\n", encoding="utf-8")
    pkexec.chmod(pkexec.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(system_prompt.platform, "system", lambda: "Linux")
    monkeypatch.setattr(system_prompt, "NO_PROMPT_SEEN", type(system_prompt.NO_PROMPT_SEEN)(), raising=False)
    monkeypatch.setattr(admin_prompt, "system_pkexec", lambda: str(pkexec), raising=False)
    monkeypatch.setattr(admin_prompt, "confirm_program", lambda: "/usr/local/libexec/blackbox/blackbox-confirm", raising=False)
    assert system_prompt.ask(["Pair this browser with Blackbox's dashboard"]) == system_prompt.CONFIRMED
    assert said.read_text(encoding="utf-8").split() == ["/usr/local/libexec/blackbox/blackbox-confirm"]
