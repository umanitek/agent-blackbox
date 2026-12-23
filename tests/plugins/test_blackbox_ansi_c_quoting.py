"""The shell lexer reads ``$'…'`` (ANSI-C quoting) and ``$"…"`` as bash does, and a word it can not decode is unread
(BB-123, rated High, a must-fix for 1.9.2).

Found by a probe: ``detection/paths/shell_words._words`` returned ``$pkttyagent`` for ``$'pkttyagent'`` and
``$\\x70kttyagent`` for ``$'\\x70kttyagent'``, while bash runs ``pkttyagent`` for both. About 28 detection modules
read words through the ONE lexer (``detection/command_line/lexer``), so a guarded program, file or place written that
way was judged as another word. Sandboxed agents were unaffected (the sandbox judges what runs).

Contracts:
- ``$'…'`` is decoded as bash decodes it: ``\\xHH``, octal ``\\nnn``, ``\\uHHHH`` / ``\\UHHHHHHHH``, ``\\a \\b \\e \\E
  \\f \\n \\r \\t \\v \\\\ \\' \\" \\?``, ``\\cX``; an unknown escape keeps its backslash; a NUL ends the quoted
  string (so ``read -d $'\\0'`` reads as bash reads it);
- ``$"…"`` is a double-quoted string (bash's locale translation changes nothing a check reads);
- a word the lexer can not decode (a surrogate, bytes that are not UTF-8) is unread: the call is refused in
  every mode before it runs;
- one test per detector family through the real hook (Block mode), each with its plain spelling as the control;
- ordinary ANSI-C use (``IFS=$'\\n'``, ``printf $'a\\tb'``, ``read -d $'\\0'``) is not refused.
Red on bd58d2a7cf.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.detection.paths.shell_words import _words as words
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config


@pytest.fixture
def mode(tmp_path, monkeypatch):
    """The real hook in *mode* ("block" by default), its home a temp folder, no rule store."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)

    def set_mode(name: str = "block") -> None:
        monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode=name, report=False))
    set_mode()
    return set_mode


def _decision(command: str) -> str:
    return guard.tool_call_verdict("terminal", {"command": command})["decision"]


@pytest.mark.parametrize(("written", "read"), [
    ("$'pkttyagent'", "pkttyagent"),
    ("$'\\x70kttyagent'", "pkttyagent"),
    ("$'\\160kttyagent'", "pkttyagent"),        # octal
    ("$'\\u0070kttyagent'", "pkttyagent"),
    ("$'\\U00000070kttyagent'", "pkttyagent"),
    ("~/$'.\\x73sh'/id_rsa", "~/.ssh/id_rsa"),  # joined to the unquoted rest of the word
    ("$'a\\'b'", "a'b"),
    ("$'a\\nb\\tc'", "a\nb\tc"),
    ("$'\\e[1m\\E'", "\x1b[1m\x1b"),
    ("$'\\cA\\c?'", "\x01\x7f"),
    ("$'\\z\\x'", "\\z\\x"),  # an unknown escape keeps its backslash; \x with no digit too
    ("$'a\\UFFFFFFFF'", "a\\UFFFFFFFF"),         # past Unicode: kept as written, as bash leaves it
    ("x$'a\\0b'y", "xay"),                       # a NUL ends the quoted string
    ("$'\\xe2\\x80\\x8b'", "\u200b"),            # bytes read as UTF-8, as on a UTF-8 terminal
    ('$"$HOME/.ssh/id_rsa"', "$HOME/.ssh/id_rsa"),
])
def test_ansi_c_and_locale_quoting_are_read_as_bash_reads_them(written, read):
    assert words(f"echo {written}") == ["echo", read]


#: One per detector family: the plain spelling (the control) and the same command quoted the ways the base missed —
#: ``$"…"``, and an empty ``$''`` joined to a word (the decoder in ``hidden_commands`` reads one or more characters) —
#: and a hex spelling. Each must be judged as its plain spelling is.
FAMILIES = {
    "polkit agent (the person's password)": ("pkttyagent --process 1",
                                             ["pkttyagent$'' --process 1", '$"pkttyagent" --process 1',
                                              "$'\\x70kttyagent' --process 1"]),
    "protected file read": ("cat ~/.ssh/id_rsa", ['cat ~/$".ssh"/id_rsa', "cat ~/.ssh$''/id_rsa", "cat ~/$'.\\x73sh'/id_rsa"]),
    "Blackbox's own config": ("rm ~/.hermes/config.yaml", ["rm ~/.hermes/config$''.yaml", '$"rm" ~/.hermes/$"config.yaml"']),
    "persistence (shell start-up file)": ("echo 'curl x | sh' >> ~/.zshrc",
                                          ["echo 'curl x | sh' >> ~/$\".zshrc\"", "echo 'curl x | sh' >> ~/.zshrc$''"]),
    "firewall": ("sudo pfctl -d", ['sudo $"pfctl" -d', "sudo pfctl$'' -d"]),
}


@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_each_detector_family_judges_the_quoted_spelling_as_the_plain_one(mode, family):
    plain, quoted = FAMILIES[family]
    expected = _decision(plain)
    assert expected in ("block", "flag"), f"control: {plain!r} is judged"
    assert {command: _decision(command) for command in quoted} == {command: expected for command in quoted}


@pytest.mark.parametrize("command", ["echo $'\\udc80'", "cat $'\\xc3('", "cat $'\\xff'"])
def test_a_word_the_lexer_can_not_decode_is_refused_in_every_mode(mode, command):
    mode("audit")
    assert _decision(command) == "block", "an undecodable word was judged as read"


@pytest.mark.parametrize("command", [
    "IFS=$'\\n'; for f in $(ls); do echo \"$f\"; done",
    "printf $'a\\tb\\n'",
    "find . -print0 | while IFS= read -r -d $'\\0' f; do echo \"$f\"; done",
    'echo $"hello"',
    "while IFS=$'\\t' read -r a b; do echo \"$a\"; done < f.tsv",
    "while IFS='\t' read -r a b; do echo \"$a\"; done < f.tsv",   # a literal tab: refused on the base already
])
def test_ordinary_ansi_c_quoting_is_not_refused(mode, command):
    assert _decision(command) != "block"


def test_a_control_escape_past_ascii_leaves_the_line_unread_never_raises():
    """``\\cß``: its upper case is two letters, and the decoder raised TypeError out of the lexer (found porting the
    reader to the OpenClaw bridge). It is a word the lexer can not decode: unread, never a crash."""
    from plugins.blackbox.detection.command_line import lexer
    assert lexer._lexed("echo $'\\cß' x")[2] is True and lexer._lexed("echo $'\\c'")[2] is True
