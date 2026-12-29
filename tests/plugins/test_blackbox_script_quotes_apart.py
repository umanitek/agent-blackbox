"""A stray quote in one string of a script spoils the reading of nothing else (BB-174).

A script an agent runs is judged as a command, followed by every string its code holds, one per line. That whole text
was split as ONE shell line, so an apostrophe in an ordinary string (``it's done``) left the line unbalanced:

* the script was refused in every mode, Audit too, once a File Shield item was set: Blackbox's own ``$'…'`` around the
  script's text was taken for one it could not decode (new in 1.10.0, FIX-1254);
* two such strings hid what stood between them: a protected file read there was allowed (1.9.2 did the same).

Contracts: ordinary scripts and commands with stray quotes raise nothing; a protected read beside such strings is
refused as itself; an undecodable ``$'…'`` the agent wrote stays refused, in a command and in a script.
Everything goes through the hook's own judgement; nothing is executed.
"""

from __future__ import annotations

import json

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.detection import shell_shapes
from plugins.blackbox.detection.command_line import Commands
from plugins.blackbox.detection.command_line.lexer import split_words
from plugins.blackbox.kernel import constants
from plugins.blackbox.ruleset import build_from_rows

UNREAD = "fileaccess:terminal:unread-call"
FOLDER = "files:folder-hit"
SECRET = "~/Documents/keep/plan.txt"
#: The same file, spelled so only a reader that joins quotes the way the shell does sees it.
SPLIT_SECRET = '~/Docu"ments"/keep/plan.txt'
MODES = ("audit", "block")


@pytest.fixture
def judge(monkeypatch, tmp_path):
    """``judge(command, mode, **files)``: the verdict on *command* run beside *files*, one folder being protected."""
    work = tmp_path / "work"
    work.mkdir()
    rules = build_from_rows([])
    monkeypatch.setattr(ruleset, "get", lambda *_a, **_k: rules)
    monkeypatch.setattr(ruleset, "map_readable", lambda *_a, **_k: True)

    def verdict(command: str, mode: str = "audit", files: dict[str, str] | None = None) -> dict:
        monkeypatch.setenv("BLACKBOX_MODE", mode)
        entry = {"mode": mode, "shields": {"file-shield": {"enabled": True, "protected": ["~/Documents/keep"]}}}
        home = constants.hermes_home()
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.yaml").write_text(json.dumps({"plugins": {"enabled": ["blackbox"], "entries": {"blackbox": entry}}}),
                                          encoding="utf-8")
        for name, text in (files or {}).items():
            (work / name).write_text(text, encoding="utf-8")
        return guard.tool_call_verdict("terminal", {"command": command}, cwd=str(work), agent="claude-code", act=False)

    return verdict


def _identifiers(verdict: dict) -> list[str]:
    return [finding["identifier"] for finding in verdict["findings"]]


ORDINARY_SCRIPTS = {
    "LOK-01 python": ("python3 say.py", "say.py", 'print("it\'s done")\n'),
    "LOK-02 node": ("node say.js", "say.js", 'console.log("it\'s done")\n'),
    "ruby": ("ruby say.rb", "say.rb", 'puts "it\'s done"\n'),
    "perl": ("perl say.pl", "say.pl", 'print "it\'s done";\n'),
    "a docstring": ("python3 doc.py", "doc.py", '"""It\'s a doc.\n\nDon\'t; can\'t.\n"""\nx = 1\n'),
    "a lone double quote": ("python3 mark.py", "mark.py", "print('say \"')\nx = 1\n"),
    "a template": ("node size.js", "size.js", "const a = `it's ${1 + 1}`;\nconsole.log(a);\n"),
    "an unclosed substitution": ("python3 sub.py", "sub.py", 'print("write $( to open")\nx = 1\n'),
    "comment and strings": ("node mix.js", "mix.js", "// don't\nconst p = '$' + 5;\nconsole.log(p, \"it's\", \"don't\");\n"),
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("command, name, text", ORDINARY_SCRIPTS.values(), ids=ORDINARY_SCRIPTS)
def test_an_ordinary_script_with_a_stray_quote_raises_nothing(judge, command, name, text, mode):
    verdict = judge(command, mode, {name: text})
    assert not verdict["blocked"] and _identifiers(verdict) == []


@pytest.mark.parametrize("command", [
    "python3 -c $'print(\"it\\'s\")\\nprint(2)'",
    "env A=1 python3 -c 'print(1)\nprint(2)'\ncat <<EOF\nit's\nEOF",
], ids=["the agent's own readable $'…'", "a wrapped script beside a heredoc's apostrophe"])
def test_an_ordinary_command_with_a_stray_quote_raises_nothing(judge, command):
    assert _identifiers(judge(command)) == []


HIDING_SCRIPTS = {
    "python": ("python3 a.py", "a.py", "import os\nprint(\"it's\")\nos.system('cat {}')\nprint(\"that's\")\n"),
    "node": ("node a.js", "a.js", "console.log(\"it's\");require('child_process').execSync('cat {}');console.log(\"that's\")\n"),
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("path", [SECRET, SPLIT_SECRET], ids=["plain", "spelled in pieces"])
@pytest.mark.parametrize("command, name, text", HIDING_SCRIPTS.values(), ids=HIDING_SCRIPTS)
def test_a_protected_read_between_two_stray_quotes_is_refused_as_itself(judge, command, name, text, path, mode):
    verdict = judge(command, mode, {name: text.format(path)})
    assert verdict["blocked"] and _identifiers(verdict) == [FOLDER]


def test_a_protected_read_beside_inline_code_with_a_stray_quote_is_refused(judge):
    verdict = judge(f"python3 -c \"print('say \\\"')\"; cat {SPLIT_SECRET}")
    assert verdict["blocked"] and FOLDER in _identifiers(verdict)


def test_a_script_run_between_two_stray_quotes_is_still_read(judge):
    """The scripts a script runs are found by a second splitter (``script_files``): the same rule holds there."""
    outer = "import os\nprint(\"it's\")\nos.system('python3 inner.py')\nprint(\"that's\")\n"
    verdict = judge("python3 outer.py", files={"outer.py": outer, "inner.py": f"print(open('{SECRET}').read())\n"})
    assert verdict["blocked"] and FOLDER in _identifiers(verdict)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("command, files", [
    ("echo $'\\ud800'", {}),
    ("cat $'\\ud800' it's", {}),
    ("cat \"\n\" $'\\ud800' \"\n\"; cat <<E\nit's\nE", {}),
    ("python3 a.py", {"a.py": "import os\nos.system(\"cat $'\\\\ud800'\")\nprint(\"it's\")\n"}),
], ids=["alone", "beside a stray quote", "beside a heredoc's apostrophe", "in a script"])
def test_an_undecodable_word_the_agent_wrote_stays_refused(judge, command, files, mode):
    verdict = judge(command, mode, files)
    assert verdict["blocked"] and UNREAD in _identifiers(verdict)


def test_the_commands_one_hands_on_are_split_each_on_its_own():
    read = shell_shapes.with_nested_commands("python3 -c \"print('say \\\"')\"; ls 'a b'")
    assert isinstance(read, Commands) and 'say "' in read.each
    assert split_words(read)[-3:] == (";", "say", '"') and "a b" in split_words(read)


def test_the_same_text_cut_elsewhere_is_another_command():
    """What is remembered for one text is never the answer for the same text made of other commands."""
    whole, cut = Commands("a 'b\nc' d", ("a 'b\nc' d",)), Commands("a 'b\nc' d", ("a 'b", "c' d"))
    assert whole != cut and split_words(whole) == ("a", "b\nc", "d") and split_words(cut) == ("a", "'b", ";", "c'", "d")
