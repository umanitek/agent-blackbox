"""A call Blackbox could not read in full is refused before it runs; text that decodes to nothing is kept as written.

Every command check reads a command through one reader (``shell_shapes.with_nested_commands``), which writes out
what the command hides. Contracts:

* the decoders behind it never raise, on any text: an escape that is not a whole one stays as written;
* a call refused in every mode stays refused whatever else its command spells;
* when the shared reader, or a check that refuses in every mode, raises on ONE call, that call is refused
  (a check that could not read its input has not checked it) — and the other checks still judge the words as written;
* when the same reader fails on a plain command too, Blackbox itself is broken: the agent keeps working (fail-open).
"""

from __future__ import annotations

import random

import pytest

from plugins.blackbox import detection, guard, ruleset
from plugins.blackbox.detection import hidden_commands, shell_shapes
from plugins.blackbox.detection.command_line import lexer, program_runs, valued_commands
from plugins.blackbox.detection.paths import shell_scripts
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config
from tests.plugins._shell_startup import protect_shell_startup


@pytest.fixture(autouse=True)
def _shell_startup_protected(monkeypatch):
    """The person protects shell startup files (DEC-261: open by default), so a write to one must still refuse."""
    protect_shell_startup(monkeypatch)


@pytest.fixture(scope="module", params=["audit", "block"])
def mode(request, tmp_path_factory):
    """One home per mode for the whole file: the first verdict in a new home fills its caches (~0.5 s)."""
    tmp_path = tmp_path_factory.mktemp("home")
    with pytest.MonkeyPatch.context() as monkeypatch:
        yield _judging(request.param, tmp_path, monkeypatch)


def _judging(mode: str, tmp_path, monkeypatch) -> str:
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", tmp_path / ".hermes"), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode=mode, report=False))
    return mode


def _verdict(command: str) -> dict:
    return guard.tool_call_verdict("terminal", {"command": command})


#: Texts the decoders keep as they are written.
PARTIAL = [r"C:\Users\me", r"a\xZZ", r"a\uZZ", r"a\UFFFFFFFF", r"a\u{FFFFFF}", r"a\8", "a\\\u00b2"]
REFUSED_IN_EVERY_MODE = ["echo x >> ~/.zshrc", "crontab /tmp/c", "rm ~/.claude/settings.json", "hermes plugins disable blackbox"]


# Every text beside one command, every command beside one text
# (each verdict costs ~1 s here: the suite's home guard wraps every file-system call).
@pytest.mark.parametrize("command,text", [(REFUSED_IN_EVERY_MODE[1], text) for text in PARTIAL] + [(each, PARTIAL[0]) for each in REFUSED_IN_EVERY_MODE])
def test_a_call_refused_in_every_mode_stays_refused_beside_a_partial_escape(mode, command, text):
    assert _verdict(f"{command}; echo $'{text}'")["decision"] == "block"
    assert _verdict(f"{command}; python3 -c 'print(\"{text}\")'")["decision"] == "block"


@pytest.mark.parametrize("text", PARTIAL)
def test_ordinary_work_with_a_partial_escape_goes_on(mode, text):
    for command in (f"echo $'{text}'", f"python3 -c 'print(\"{text}\")'", f"node -e 'console.log(\"{text}\")'"):
        assert _verdict(command)["decision"] == "", command


@pytest.mark.parametrize("text,expected", [(r"C:\Users", r"C:\Users"), (r"\x2fDocuments", "/Documents"), (r"\057a", "/a"),
                                           (r"\u{2f}a", "/a"), (r"\/a", "/a"), (r"a\8", r"a\8"), (r"a\UFFFFFFFF", r"a\UFFFFFFFF")])
def test_a_whole_escape_is_decoded_and_a_partial_one_kept(text, expected):
    assert shell_scripts._unescape(text) == expected


@pytest.mark.parametrize("command", [
    r"""python3 -c "print('C:\Users\me')" """, r"""python3 -c "open('C:\Users\me\notes.txt')" """, r"""node -e "console.log('D:\Xfer\new')" """,
    r"""printf 'C:\Users\x\n'""", r"""grep -rn 'C:\\Users' docs/""", r"""git commit -m 'fix \Users and \x handling'""",
    r"""sed -i 's/\xZZ/y/' notes.txt""", r"""cat > win.ps1 <<'E'
cd C:\Users\me
E""", r"""bash -c 'echo \\server\Users'"""])
def test_ordinary_commands_with_windows_paths_and_regexes_go_on(mode, command):
    assert _verdict(command)["decision"] == "", command


def test_ordinary_content_with_characters_no_path_may_hold_goes_on(mode):
    for content in ("~\x00 binary-ish", "lone \ud800 surrogate ~", r"C:\Users\me"):
        answer = guard.tool_call_verdict("write_file", {"path": "/w/app/notes.txt", "content": content})
        assert answer["decision"] == "", (content, answer)


def test_characters_no_path_may_hold_hide_nothing(mode):
    for extra in ("echo ~\x00", "echo ~\ud800/x", "ls /for ?~\x00"):
        assert _verdict(f"crontab /tmp/c; {extra}")["decision"] == "block", extra
    for command in REFUSED_IN_EVERY_MODE:
        assert _verdict(f"{command}; echo ~\ud800")["decision"] == "block", command
    assert _verdict("cron\x00tab /tmp/c")["decision"] == "block"   # read as the shell reads it


def test_observing_events_pass_a_text_they_can_not_read(mode):
    for context in ("in-user-prompt", "in-tool-output"):
        assert guard.text_verdict([(context, r"see C:\Users\me and \UFFFFFFFF")])["decision"] == ""


PIECES = ["\\", "\\x", "\\u", "\\U", "\\u{", "}", "\\8", "\\777", "\u00b2", "\ud800", "\x00", "\n", "'", '"', "`", "$'", "$(", ")", "${", "{", "a", "/", "~",
          "FFFFFFFF", "41", "=", "|", ";", "<<E\n", "E\n", "&", ">", "[", "]", "(", ",", "+", " ", "python3 -c ", "node -e ", "sh -c ", "printf ", "echo ",
          "base64 -d", "fromhex('", "b64decode('", "codecs.decode('", "Buffer.from('", "subprocess" + ".run(['", "sys.argv[1]", "for x in ", "do ", "done",
          "env ", "script ", "timeout ", "tar --to-command=", "PAGER=", "{a,b}", "{1..9}"]


def test_no_decoder_or_reader_raises_on_any_text():
    readers = {"_unescape": shell_scripts._unescape, "_decoded": shell_scripts._decoded,
               "_paths_in_code": lambda text: shell_scripts._paths_in_code("python3", text, ("a", "b")),
               "hidden_commands": hidden_commands.hidden_commands, "code_commands": lambda text: hidden_commands.code_commands(text, "node", ("a",)),
               "undecidable": hidden_commands.undecidable, "unresolved": lexer.unresolved,
               "valued_commands": lambda text: valued_commands.valued_commands(text.split(" ")),
               "program_runs": lambda text: list(program_runs.program_runs(text)), "with_nested_commands": shell_shapes.with_nested_commands,
               **{f"_decode_bytes {how}": (lambda text, how=how: shell_scripts._decode_bytes(text, how)) for how in ("hex", "base32", "base64")}}
    source, raised = random.Random(20261215), {}
    for _ in range(1500):
        text = "".join(source.choice(PIECES) for _ in range(source.randint(1, 14)))
        for name, reader in readers.items():
            try:
                reader(text)
            except Exception as exc:
                raised.setdefault(name, f"{type(exc).__name__} on {text!r}")
    assert raised == {}


# -- the class: one reader that raises must not silence the checks ---------------------------------------------------

ODD = "odd-text"


def _raises_on_odd(real):
    def reader(*args, **kwargs):
        if any(ODD in str(arg) for arg in args):
            raise RuntimeError("unreadable")
        return real(*args, **kwargs)
    return reader


def test_a_command_the_shared_reader_can_not_read_is_refused_and_says_so(mode, monkeypatch):
    monkeypatch.setattr(shell_shapes, "hidden_commands", _raises_on_odd(shell_shapes.hidden_commands))
    verdict = _verdict(f"python3 -c 'print(\"{ODD}\")'")
    assert verdict["decision"] == "block" and "could not read" in verdict["message"], verdict
    also = _verdict(f"crontab /tmp/c; python3 -c 'print(\"{ODD}\")'")   # the words as written are still judged
    assert {"startup-item"} <= {finding["matched"] for finding in also["findings"]}, also
    assert _verdict("python3 -c 'print(1)'")["decision"] == ""


@pytest.mark.parametrize("check", ["detect_guard_tamper", "detect_hook_switch_off", "detect_persistence_write", "detect_custom_fileaccess"])
def test_a_call_an_every_mode_check_raises_on_is_refused(mode, monkeypatch, check):
    monkeypatch.setattr(detection, check, _raises_on_odd(getattr(detection, check)))
    assert _verdict(f"ls {ODD}")["decision"] == "block"
    assert _verdict("ls")["decision"] == ""


def test_the_hermes_hook_refuses_it_too(mode, monkeypatch):
    monkeypatch.setattr(shell_shapes, "hidden_commands", _raises_on_odd(shell_shapes.hidden_commands))
    answer = hooks.on_pre_tool_call("terminal", {"command": f"python3 -c 'print(\"{ODD}\")'"})
    assert answer and answer["action"] == "block"


@pytest.mark.parametrize("broken", ["detect_guard_tamper", "reader"])
def test_a_reader_broken_for_every_call_lets_the_agent_work(mode, monkeypatch, broken):
    def broke(*_args, **_kwargs):
        raise NameError("broken")
    monkeypatch.setattr(*((shell_shapes, "hidden_commands") if broken == "reader" else (detection, broken)), broke)
    assert _verdict("python3 -c 'print(1)'")["decision"] == ""
    assert _verdict("crontab /tmp/c")["decision"] == "block"   # what still works still refuses
