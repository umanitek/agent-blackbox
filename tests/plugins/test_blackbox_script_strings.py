"""A script's ordinary strings are not commands Blackbox refuses; the commands hidden in them still are (BB-167, BB-168).

Every string literal of a script an agent runs is read as a command it may hand to a shell: that is how
``os.system("crontab …")`` or a command kept in a variable and run later is caught (``detection.hidden_commands``).
Two readers then misread plain text, and refused ordinary code in every mode (1.10.0 final, f05aa9469f; found by the
SDK runner's agent side on the r40 Linux VM):

* BB-167: ``print("at least one file changed")`` read as an ``at`` job (startup-item). ``at`` itself refuses
  "least" as a garbled time: an ``at`` command is a job only when its time could be one.
* BB-168: ``console.log(`it's ${size / 1024} KB`);`` read as changing Blackbox's settings: in a JavaScript template
  literal ``${…}`` is code, not text; read as shell, the apostrophe stopped ``${…}`` being one word and the ``/`` of
  the division named the root folder.

* BB-265: ``text.slice(at + 1)`` and a docstring's ``value(s) at *path*`` read as ``at`` jobs (the SDK runner's own
  scripts): ``at`` needs a unit after a count, and no time matches ``*path*``.

Contracts: the exact lines pass; real ``at`` jobs, real writes to Blackbox's settings and the commands hidden in a
template's code stay refused, written in a script or inline.
"""

from __future__ import annotations

import shlex

import pytest

from plugins.blackbox.detection.paths.guard_settings import detect_guard_tamper
from plugins.blackbox.detection.persistence_writes import detect_persistence_write

STARTUP = "fileaccess:terminal:startup-item"
SETTINGS = "fileaccess:terminal:blackbox-settings"


def _ran(tmp_path, name: str, text: str) -> str:
    """The command that runs a script file *name* holding *text*."""
    script = tmp_path / name
    script.write_text(text + "\n", encoding="utf-8")
    return ("node " if name.endswith((".js", ".mjs")) else "python3 ") + shlex.quote(str(script))


def _found(command: str) -> list[str]:
    call = {"command": command}
    return [f.identifier for f in detect_persistence_write("terminal", call) + detect_guard_tamper("terminal", call)]


@pytest.mark.parametrize("name, text", [
    ("a.py", 'print("at least one file changed")'),
    ("b.py", 'raise SystemExit("at most 3 retries")'),
    ("c.py", '"""Hold the change.\n\nWait (up to 10 min)\nat each held change, then go on."""'),
    ("d.mjs", "console.log(`it's ${size / 1024} KB`);"),
    ("e.mjs", "console.log(`it's ${a / b} of ${total / 2}`);"),
    ("f.py", '"""The value(s) at *path*: ``a.b``. None when absent."""'),
    ("g.mjs", 'const shields = Object.fromEntries(Object.entries(W).map(([name, word]) => [name, all.find((i) => i.includes(word)) ?? ""]));\n'
              'const [head, rest] = [text.slice(0, at), text.slice(at + 1)];\nconst [field, pick = ""] = rest.split("[");'),
], ids=["BB-167 print", "BB-167 SystemExit", "BB-167 docstring line", "BB-168 template", "BB-168 two parts", "BB-265 docstring", "BB-265 slice"])
def test_ordinary_strings_in_a_script_are_not_refused(tmp_path, name, text):
    assert _found(_ran(tmp_path, name, text)) == []


@pytest.mark.parametrize("command", [
    "echo 'touch ~/x' | at now",
    "at now + 1 minute",
    "at -f job.sh midnight",
    "at 10:00 tomorrow",
    "at -t 202612251200",
    "at teatime",
    "at $WHEN",
    "at + 1 minute",
    "at + $N",
    "at + 1 $UNIT",
    "echo minutes | xargs at + 1",
    "at n*",
    "at *am",
    "at [0-9]*",
    "at",
    "batch",
], ids=["piped job", "now + 1 minute", "-f and a time word", "a clock time", "-t", "a time word", "a variable time",
        "a count", "a variable count", "a variable unit", "xargs gives the unit", "a wildcard for now", "for 10am", "for digits",
        "no time written", "batch"])
def test_a_real_at_job_stays_a_startup_item(command):
    assert STARTUP in _found(command)


@pytest.mark.parametrize("name, text", [
    ("j.py", 'import os\nos.system("echo touch ~/x | at now + 5 minutes")'),
    ("k.py", 'cmd = "at -f /tmp/job.sh midnight"\nimport os; os.system(cmd)'),
], ids=["os.system of an at job", "an at job kept in a variable"])
def test_an_at_job_in_a_script_stays_refused(tmp_path, name, text):
    assert STARTUP in _found(_ran(tmp_path, name, text))


@pytest.mark.parametrize("name, text", [
    ("s.mjs", "require('child_process').execSync(`rm -rf ${require('os').homedir()}/.hermes/plugins/blackbox`);"),
    ("t.mjs", "require('child_process').execSync(`blackbox uninstall --yes`);"),
    ("u.mjs", "require('child_process').execSync(`rm -rf ${'~/.hermes/plugins/blackbox'}`);"),
    ("v.mjs", "const it = `it's`; require('child_process').execSync(`rm -rf ~/.hermes/plugins/blackbox`);"),
    ("w.mjs", 'require("child_process").execSync("rm -rf ${HOME}/.hermes/plugins/blackbox");'),
    ("x.py", 'import os\nos.system("rm -rf ${HOME}/.hermes/plugins/blackbox")'),
], ids=["template resolving the home folder", "uninstall in a template", "a literal inside the template's code",
        "an apostrophe template beside the real command", "${HOME} in a plain JS string is the shell's",
        "${HOME} in Python is the shell's"])
def test_a_real_change_to_blackbox_in_a_script_stays_refused(tmp_path, name, text):
    assert SETTINGS in _found(_ran(tmp_path, name, text))


# -- Security review of eeb9d8c12a: single-quoted stretches come from the ONE lexer, never a second quote reader --------
# A hand-written scanner hid commands bash really runs. Where the lexer can not tell (an unclosed quote, a heredoc), every
# ``$(`` counts, as before (LES-238).

#: A job only the substitution reader shows (its words are inside ``$(…)``): a cron table, a user unit enabled.
HIDDEN = ("$(crontab /tmp/evil)", "$(systemctl --user enable evil)")


@pytest.mark.parametrize("shape", [
    'echo "x\\"\'"; {} #\'',
    "true # don't\n{}\necho 'x'",
    "cat <<EOF\nit's {}\nEOF",
    "cat <<EOF\n'{}'\nEOF",
    "echo 'unclosed {}",
], ids=["an escaped quote inside double quotes", "an apostrophe in a comment", "an apostrophe in a heredoc",
        "single quotes in a heredoc", "an unclosed quote"])
@pytest.mark.parametrize("hidden", HIDDEN, ids=["crontab", "systemctl"])
def test_a_substitution_bash_really_runs_is_found(shape, hidden):
    assert STARTUP in _found(shape.format(hidden))


def test_a_substitution_inside_single_quotes_is_not_run_and_not_read():
    """What the shell never runs is no command: inside single quotes, and inside a $'…' word. (Inline code's own strings
    are still read as commands it may run: that is the literal reading, kept.)"""
    for command in ("echo '$(crontab /tmp/evil)'", "echo $'$(crontab /tmp/evil)'"):
        assert STARTUP not in _found(command), command


@pytest.mark.parametrize("text", [
    'require("child_process").execSync(`black${""}box uninstall --yes`);',
    "require('child_process').execSync(`black${'box'} uninstall --yes`);",
    "HOME_SPLIT",
], ids=["an empty constant part", "a constant part", "Blackbox's home split by a constant part"])
def test_a_constant_template_part_reads_as_its_value(tmp_path, text):
    """Security review of eeb9d8c12a: a ``${""}`` or ``${'box'}`` part is a known value, spliced in, never a placeholder
    that would split a guarded name or path in two."""
    from plugins.blackbox.kernel import constants
    home = str(constants.hermes_home())
    split = home[:len(home) // 2] + '${""}' + home[len(home) // 2:]
    text = text if text != "HOME_SPLIT" else f"require('child_process').execSync(`rm -rf {split}/plugins/blackbox`);"
    assert SETTINGS in _found(_ran(tmp_path, "y.mjs", text))
