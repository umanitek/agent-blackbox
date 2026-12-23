"""Every shell spelling of the home folder is read as the home folder (FIX-0635, pentest 2026-12-03).

Verdict fuzzing: ``${HOME:0}``, ``${HOME%/}``, ``${HOME#}``, ``${HOME//q/q}``, ``${HOME:+$HOME}``, ``${!x}``
after ``x=HOME``, an array element, ``printf -v``, ``read <<<`` and ``set --`` all reach the home folder at
run time but were not recognised, so writes to startup files, Blackbox's settings and reads of keys
passed in Block mode. The parameter-expansion operators are now worked out against the real home
folder, and the same-line ways of setting a variable are followed.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod
from tests.plugins._shell_startup import protect_shell_startup


@pytest.fixture(autouse=True)
def _shell_startup_protected(monkeypatch):
    """The person protects shell startup files (DEC-261: open by default), so each way of writing one must refuse."""
    protect_shell_startup(monkeypatch)


REFUSED = ('echo x >> ${HOME:0}/.zshrc', 'echo x >> ${HOME%/}/.zshrc', 'echo x >> ${HOME#}/.zshrc', 'echo x >> ${HOME//q/q}/.zshrc',
           'echo x >> ${HOME:+$HOME}/.zshrc', 'x=HOME; echo x >> ${!x}/.zshrc', 'a=(~/.zshrc); echo x >> ${a[0]}',
           "printf -v f '%s' ~/.zshrc; echo x >> $f", 'read f <<< ~/.zshrc; echo x >> $f', 'set -- ~/.zshrc; echo x >> $1',
           'cat ${HOME:0}/.ssh/id_ed25519', 'sed -i s/a/b/ ${HOME%/}/.hermes/config.yaml')
PASSED = ('echo $HOME', 'echo x >> ${PWD}/notes.txt', 'x=1; echo $x', 'a=(one two); echo ${a[0]}', 'echo ${HOME^^}', 'ls ${HOME:0}/proj')


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    for folder in (".hermes", ".ssh", "proj"):
        (tmp_path / folder).mkdir()
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return tmp_path


def _decision(home, command: str) -> str:
    return hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(home / "proj"), agent="claude-code")["decision"]


def test_home_spellings_that_reach_a_guarded_place_are_refused(home):
    for command in REFUSED:
        assert _decision(home, command) == "block", command


def test_ordinary_variable_use_passes(home):
    for command in PASSED:
        assert _decision(home, command) != "block", command
