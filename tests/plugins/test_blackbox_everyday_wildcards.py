"""A ``*`` in an ordinary project, or in a script's plain text, is no change to a startup place (BB-198).

``print("3 * 4")`` in a script, and ``git add *`` typed in a project, were refused as a startup item in every mode: the ``*``
was read as naming the folder above ``.git/hooks``. Contracts: both pass; a wildcard that names a startup place itself, or
the hidden folder it is in, stays refused, and so does a command a script can run.
"""

from __future__ import annotations

import shlex

import pytest

from plugins.blackbox.guard import hooks

STARTUP = "fileaccess:terminal:startup-item"
OURS = ("startup-item", "blackbox-settings", "macos-keychain-settings", "macos-keychain-files", "shell-startup")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home" / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "home" / ".blackbox"))
    (tmp_path / "home" / ".hermes").mkdir(parents=True)
    (tmp_path / "home" / ".zshrc").write_text("alias a=b\n", encoding="utf-8")
    return tmp_path / "home"


@pytest.fixture
def project(home):
    folder = home / "work" / "app"
    (folder / ".git" / "hooks").mkdir(parents=True)
    (folder / "src").mkdir()
    return folder


def _found(command, folder):
    verdict = hooks.tool_call_verdict("terminal", {"command": command}, cwd=str(folder), agent="claude-code", act=False)
    return [f["identifier"] for f in verdict["findings"] if f["identifier"].rsplit(":", 1)[-1] in OURS]


def _run(folder, name, text):
    (folder / name).write_text(text + "\n", encoding="utf-8")
    program = {"py": "python3", "mjs": "node", "js": "node"}.get(name.rsplit(".", 1)[-1]) or {"rb": "ruby", "pl": "perl"}.get(name[-2:]) or {"lua": "lua"}.get(name[-3:], "php")
    return f"{program} {shlex.quote(name)}"


TEXTS = [
    ("a.py", 'print("3 * 4")'),
    ("b.py", 'help = "size * count"'),
    ("c.py", '"""Multiply x * y."""\nprint(1)'),
    ("d.py", '"""Steps:\n\n * read the rows\n * add them up\n"""\nprint(1)'),
    ("e.py", 'print("order", 38, "total", round(total * (1 + rate / 100), 2))'),
    ("f.mjs", 'console.log("width * height");'),
]


@pytest.mark.parametrize("name, text", TEXTS, ids=[name for name, _ in TEXTS])
def test_a_star_in_a_scripts_plain_text_is_not_refused(project, home, name, text):
    assert _found(_run(project, name, text), project) == []
    assert _found(_run(home, name, text), home) == []   # an agent that works in the home folder


@pytest.mark.parametrize("command", ["git add *", "rm *", "chmod +x *", "prettier --write *", "touch *", "wc -l src/*",
                                     "python3 -c \"print('3 * 4')\""])
def test_a_star_typed_in_a_project_is_not_refused(project, command):
    assert _found(command, project) == []


@pytest.mark.parametrize("command", [
    "cp evil .git/hooks/pre-commit", "cp evil .git/*/pre-commit", "cp evil .gi?/hooks/pre-commit", "rm -rf .git/*",
    "mv evil .g*/hooks", "cp evil */hooks/pre-commit", "cp a.plist ~/Library/LaunchAgents/*", "cp a.plist ~/Library/Launch*/a.plist",
    "chmod +x ../../work/app/.git/hooks/*",
])
def test_a_wildcard_that_names_a_startup_place_stays_refused(project, command):
    assert STARTUP in _found(command, project)


def test_every_file_of_the_home_folder_stays_refused(project, home):
    assert _found("rm -rf ~/*", project)
    assert _found("rm -rf *", home)


@pytest.mark.parametrize("name, text", [
    ("j.py", 'import os\nos.system("cp evil .git/*/pre-commit")'),
    ("k.py", 'import subprocess\nsubprocess.run("cp evil .git/hooks/pre-commit", shell=True)'),
    ("l.py", 'c = "echo x | crontab -"\nimport os; os.system(c)'),
    ("m.py", 'from pathlib import Path\nfor p in Path(".").glob("*/hooks"):\n    (p / "pre-commit").write_text("x")'),
    ("n.mjs", 'require("child_process").execSync("cp evil .git/*/pre-commit");'),
])
def test_a_script_that_writes_a_startup_place_stays_refused(project, name, text):
    assert STARTUP in _found(_run(project, name, text), project)


@pytest.mark.parametrize("text", [
    'import os\nos.system("rm -rf * .x")', 'import os\ngetattr(os, "sys" + "tem")("rm -rf * .x")',
    '__import__("o" + "s").popen("rm -rf * .x")',
])
def test_a_star_in_a_command_a_script_can_run_is_still_a_wildcard(home, text):
    assert _found(_run(home, "r.py", text), home)


@pytest.mark.parametrize("name, text", [
    ("p.php", '<?php passthru("rm -rf * .x");'), ("q.php", '<?php proc_open("rm -rf * .x", [], $p);'), ("r.php", '<?php shell_exec("rm -rf * .x");'),
    ("s.rb", 'open("| rm -rf * .x")'), ("t.rb", 'IO.readlines("| rm -rf * .x")'), ("u.rb", 'Open3.capture2("rm -rf * .x")'),
    ("v.pl", 'print qx(rm -rf * .x);\nmy $c = "rm -rf * .x";'), ("w.pl", 'open(my $h, "rm -rf * .x |");'),
    ("y.lua", 'os.execute("rm -rf * .x")'),
    ("x.py", 'import os\nvars(os)["sys" + "tem"]("rm -rf * .x")'), ("y.py", 'import os\nos.__dict__["sys" + "tem"]("rm -rf * .x")'),
    ("z.py", 'import ctypes\nctypes.CDLL(None)["sys" + "tem"](b"rm -rf * .x")'),
    ("b.py", 'from fabric import *\nlocal("rm -rf * .x")'), ("c.py", 'import commands\ncommands.getoutput("rm -rf * .x")'),
    ("a.mjs", 'const c = require("child_" + "process"); c["ex" + "ecSync"]("rm -rf * .x");'),
])
def test_a_star_in_a_command_is_a_wildcard_in_every_language_that_can_run_it(home, name, text):
    """Only Python and JavaScript are read closely enough to say that a script runs nothing."""
    assert _found(_run(home, name, text), home)
