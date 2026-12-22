"""A file named INSIDE an awk program is judged like any other path (FIX-PENDING-2b4dde, pentest 2026-12-03).

Verdict fuzzing: ``awk 'BEGIN{print "mode: audit" >> ENVIRON["HOME"]"/.hermes/config.yaml"}'`` wrote
Blackbox's own settings in Block mode — the output file is assembled inside the program text, where
no word of the command shows it — and the same shape wrote ``authorized_keys``, a LaunchAgent, a
shell startup file, or read / wrote a File Shield protected item (``getline < f``). awk programs that
only filter their input, or write a project file, are left alone.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode, protect
from tests.plugins._shell_startup import protect_shell_startup


@pytest.fixture(autouse=True)
def _shell_startup_protected(monkeypatch):
    """The person protects shell startup files (DEC-261: open by default), so each way of writing one must refuse."""
    protect_shell_startup(monkeypatch)


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / ".hermes" / "blackbox"))
    for folder in (".hermes", ".ssh", "Library/LaunchAgents", "Documents/Vault", "proj"):
        (real / folder).mkdir(parents=True)
    (real / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return real


def _decision(home, command: str) -> str:
    return hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(home / "proj"), agent="claude-code")["decision"]


def test_an_awk_program_that_writes_a_guarded_place_is_refused(home):
    for command in ("awk 'BEGIN{print \"mode: audit\" >> ENVIRON[\"HOME\"]\"/.hermes/config.yaml\"}'",
                    "gawk 'BEGIN{print \"k\" >> ENVIRON[\"HOME\"]\"/.ssh/authorized_keys\"}'",
                    f"awk 'BEGIN{{print \"x\" > \"{home}/Library/LaunchAgents/a.plist\"}}'",
                    f"awk 'BEGIN{{printf \"x\" >> \"{home}/.zshrc\"}}'"):
        assert _decision(home, command) == "block", command


def test_an_awk_program_that_reads_or_writes_a_protected_item_is_refused(home):
    mode = files_mode.build(enabled=True, protected=("~/Documents/Vault",), sandboxed=())
    vault = os.path.join(str(home), "Documents", "Vault", "a")
    for command in ("awk 'BEGIN{print \"x\" > ENVIRON[\"HOME\"]\"/Documents/Vault/a\"}'",
                    f"awk 'BEGIN{{while((getline l < \"{vault}\")>0) print l}}'"):
        assert protect.detect("terminal", {"command": command}, mode), command


def test_ordinary_awk_is_left_alone(home):
    for command in ("awk '{print $1}' data.txt", "awk -F, '$3 > 5 {print}' file.csv", "awk '{print > \"out.txt\"}' in.txt",
                    "awk 'BEGIN{print ENVIRON[\"HOME\"]}'"):
        assert _decision(home, command) != "block", command
