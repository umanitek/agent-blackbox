"""What the person reads while they confirm a change is all there and all visible: text that came from
elsewhere can not move the cursor, start a line of its own, change direction or hide
(``kernel.display_safety.show_hidden``; ``blackbox approve``, ``blackbox stop`` and the password prompt).
"""

from __future__ import annotations

import io

import pytest

from plugins.blackbox.approvals import approve_command, stop_command, system_prompt
from plugins.blackbox.kernel import display_safety, session_token

#: One of each kind: escape, carriage return, line feed, C1 control, right-to-left override, isolate,
#: zero-width space, line separator, no-break space, Hangul filler.
HIDDEN = "\x1b\r\n\x9b\u202e\u2066\u200b\u2028\u00a0\u3164"
REASON = f"Stop protecting ~/a{HIDDEN}b from AI agents"


class Tty:
    def __init__(self, typed: str = "") -> None:
        self._typed, self.shown = io.StringIO(typed), io.StringIO()

    def readline(self) -> str:
        return self._typed.readline()

    def write(self, text: str) -> int:
        return self.shown.write(text)

    def flush(self) -> None:
        pass


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(session_token, "read", lambda: "token")


def _nothing_hidden(text: str) -> bool:
    return not any(char in text.replace("\n", "") for char in HIDDEN if char != "\n")


@pytest.mark.parametrize("char", HIDDEN, ids=lambda char: f"U+{ord(char):04X}")
def test_each_hidden_character_is_shown_as_its_code(char):
    assert display_safety.show_hidden(f"a{char}b") == f"a<U+{ord(char):04X}>b"


def test_ordinary_text_reads_as_it_is_written():
    for text in ("Stop protecting ~/Documents/Résumé “final” – 東京 (File Shield)", "C:\\\\Users\\\\me", "שלום"):
        assert display_safety.show_hidden(text) == text


def test_a_very_long_text_says_how_much_is_left_out():
    shown = display_safety.show_hidden("x" * 5000, limit=100)
    assert shown == "x" * 100 + "… (4900 more characters)"


def test_approve_shows_each_reason_on_its_one_line(monkeypatch):
    monkeypatch.setattr(approve_command, "_call", lambda *_a, **_k: {"waiting": [{"id": "a" * 24, "reasons": [REASON]}]})
    tty = Tty("n\n")
    assert approve_command.approve("http://127.0.0.1:9", tty, run=lambda *_a: 1) == 0
    [first, *rest] = tty.shown.getvalue().splitlines()
    assert _nothing_hidden(tty.shown.getvalue())
    assert first.startswith("Turn protection DOWN: Stop protecting ~/a<U+001B>") and first.endswith("b from AI agents")
    assert len(rest) == 1 and rest[0].startswith("Approve this change?"), "no line the text made up"


def test_approve_and_stop_show_an_error_the_same_way(monkeypatch):
    answers = {"/api/companion/approvals": {"waiting": [{"id": "a" * 24, "reasons": ["x"]}]},
               "/api/approvals/terminal-challenge": {"ok": False, "error": REASON}}
    monkeypatch.setattr(approve_command, "_call", lambda _url, path, *_a, **_k: answers[path])
    tty = Tty("y\n")
    assert approve_command.approve("http://127.0.0.1:9", tty, run=lambda *_a: 1) == 1
    assert _nothing_hidden(tty.shown.getvalue()) and "<U+202E>" in tty.shown.getvalue()
    monkeypatch.setattr(stop_command, "_send", lambda *_a: (500, {"errors": [REASON]}))
    tty = Tty()
    assert stop_command.stop("http://127.0.0.1:9", tty) == 1
    assert _nothing_hidden(tty.shown.getvalue()) and tty.shown.getvalue().count("\n") == 1


def test_the_password_prompt_shows_it_the_same_way():
    text = system_prompt.prompt_text([REASON])
    assert _nothing_hidden(text) and "\n" not in text and "<U+202E>" in text and text.endswith("Only if YOU asked for it.")


@pytest.mark.parametrize("char", "\u180b\u180d\ufe00\ufe0f\U000e0100\U000e01ef", ids=lambda char: f"U+{ord(char):04X}")
def test_a_variation_selector_is_shown_as_its_code(char):
    assert display_safety.show_hidden(f"a{char}b") == f"a<U+{ord(char):04X}>b"


def test_the_protect_every_agent_question_lists_folders_the_same_way(monkeypatch, capsys):
    from plugins.blackbox.attach import command
    row = {"target": f"/home/me/{HIDDEN}work", "kind": "hermes", "protected": False}
    monkeypatch.setattr(command.attach, "attach_all", lambda **_kinds: {"hermes": [row], "openclaw": []})
    monkeypatch.setattr(command.attach, "is_declined", lambda *_a: False)
    monkeypatch.setattr(command, "_ask_terminal", lambda _question: "n")
    assert command._confirm_every_agent({}) == "no"
    listed = capsys.readouterr().out
    assert _nothing_hidden(listed) and "/home/me/<U+001B>" in listed and "work (hermes, not protected)" in listed
