"""The Linux reader of Blackbox's refusal marks in the person's systemd journal.

Security finding (OS attack-surface map DOM-006 N12.12, Linux): the marks are selected by their
identifier (``blackbox-hook``), which any process of the person can write with ``logger -t`` or
``systemd-cat``, and one look reads at most a window of them. The runner writes its marks over
journald's native protocol only, so the reader asks for that transport and nothing else: cheap
forged lines never fill the window. The window itself is one contract the spool reads (a full read
is could-not-tell); a drift test holds the two numbers equal.

CI (GitHub's Linux runner has journald): every test runs with journald's socket at a missing path unless
it binds its own, so the placement check never runs a real ``journalctl`` first, and a datagram to the
host's journal fails the test (:func:`_no_host_journal`).
"""

from __future__ import annotations

import os
import subprocess

import pytest

from plugins.blackbox.agent_hooks.observe import platform as observe_platform
from plugins.blackbox.agent_hooks.observe.platform import linux as linux_platform
from plugins.blackbox.agent_hooks.observe.platform.linux import journal as linux_journal

HOST_JOURNAL = linux_journal.JOURNAL_SOCKET


@pytest.fixture(autouse=True)
def _no_host_journal(monkeypatch, tmp_path):
    """No journald unless a test binds its own: the host's (CI's runner has one) is never asked or written."""
    import socket
    monkeypatch.setattr(linux_journal, "JOURNAL_SOCKET", str(tmp_path / "no-journald"))
    sendto = socket.socket.sendto

    def refuse_the_host(self, data, *rest):
        assert HOST_JOURNAL not in [str(item) for item in rest], "a test wrote to the host's journal"
        return sendto(self, data, *rest)

    monkeypatch.setattr(socket.socket, "sendto", refuse_the_host)


def test_only_marks_written_over_the_native_protocol_are_read(monkeypatch, tmp_path):
    asked: list[list[str]] = []

    def run(args, **_kwargs):
        asked.append(list(args))
        return subprocess.CompletedProcess(args, 0, stdout='{"BLACKBOX_SPOOL_ID": "1-2-0123abcd", "_PID": "7"}\n', stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    (tmp_path / "cursor").write_text("s=1", encoding="utf-8")   # past the first look, which only sets the place
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks == [{"BLACKBOX_SPOOL_ID": "1-2-0123abcd", "_PID": "7"}]
    assert "_TRANSPORT=journal" in asked[0], f"logger and systemd-cat lines would fill the window: {asked[0]}"
    assert "--identifier=blackbox-hook" in asked[0]


@pytest.mark.parametrize("held", ["\x85", "\u2028", "\u2029"], ids=ascii)
def test_a_mark_is_read_whatever_its_tool_name_holds(monkeypatch, tmp_path, held):
    """journalctl writes one entry per line; JSON keeps these characters as they are, and Python also ends a line at them."""
    line = f'{{"BLACKBOX_SPOOL_ID": "1-2-0123abcd", "BLACKBOX_TOOL": "a{held}b"}}\n'
    monkeypatch.setattr(subprocess, "run", lambda args, **_: subprocess.CompletedProcess(args, 0, stdout=line, stderr=""))
    (tmp_path / "cursor").write_text("s=1", encoding="utf-8")
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks == [{"BLACKBOX_SPOOL_ID": "1-2-0123abcd", "BLACKBOX_TOOL": f"a{held}b"}]


def test_the_linux_window_is_the_one_the_spool_reads():
    assert linux_platform.MAX_JOURNAL_MARKS * linux_platform.MAX_JOURNAL_PAGES == observe_platform.JOURNAL_WINDOW


def test_with_no_cursor_the_place_is_set_at_the_journal_end_so_the_first_mark_is_not_lost(monkeypatch, tmp_path):
    """Review of N12.12: journalctl writes its cursor only after showing a matching entry, so with no
    Blackbox mark yet every look was a "first" one and the first real refusal mark was read and
    dropped. A missing cursor is now placed at the end of the person's whole journal, unfiltered."""
    asked: list[list[str]] = []

    def run(args, **_kwargs):
        asked.append(list(args))
        return subprocess.CompletedProcess(args, 0, stdout='{"__CURSOR": "s=abc;i=1", "MESSAGE": "any line"}\n', stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    cursor = tmp_path / "cursor"
    assert linux_platform.journal_marks("blackbox-hook", str(cursor)) == []
    assert cursor.read_text(encoding="utf-8") == "s=abc;i=1", "no place set: the next look's first mark is dropped again"
    assert not any(arg.startswith("--identifier") for arg in asked[0]), "the place must be the whole journal's end"


class _PagedJournal:
    """journalctl as the reader calls it: each call shows the next ``--lines`` marks after the cursor
    file's place and moves the place to the last one shown (as ``--cursor-file`` does)."""

    def __init__(self, total: int, real_at: int) -> None:
        self.total, self.real_at, self.calls = total, real_at, 0

    def run(self, args, **_kwargs):
        self.calls += 1
        cursor_file = next(arg.split("=", 1)[1] for arg in args if arg.startswith("--cursor-file="))
        lines = int(next(arg.split("=", 1)[1] for arg in args if arg.startswith("--lines=")))
        with open(cursor_file, encoding="utf-8") as handle:
            place = int(handle.read().strip().removeprefix("s=") or 0)
        shown = range(place, min(place + lines, self.total))
        out = "".join('{"BLACKBOX_SPOOL_ID": "%s"}\n' % ("1-2-feedf00d" if index == self.real_at else "1-2-0123abcd")
                      for index in shown)
        if shown:
            with open(cursor_file, "w", encoding="utf-8") as handle:
                handle.write(f"s={shown[-1] + 1}")
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr="")


def test_one_look_pages_on_from_the_cursor_until_a_short_page(monkeypatch, tmp_path):
    """DOM-006 N12.12 (the manager's order: page with the cursor): 600 forged marks used to push a
    real one at 550 to the next look, and a flood at every look hid it for good. One look now reads
    on, page after page, until a page comes back short."""
    journal = _PagedJournal(total=600, real_at=550)
    monkeypatch.setattr(subprocess, "run", journal.run)
    (tmp_path / "cursor").write_text("s=0", encoding="utf-8")
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert len(marks) == 600 and {"BLACKBOX_SPOOL_ID": "1-2-feedf00d"} in marks
    assert len(marks) < observe_platform.JOURNAL_WINDOW, "a complete read must not read as could-not-tell"


def test_a_look_stops_at_the_window_and_reads_on_at_the_next(monkeypatch, tmp_path):
    """A flood past the window still ends the look full (could-not-tell, reported by the spool), and
    the next look goes on from the cursor: nothing is skipped."""
    window = observe_platform.JOURNAL_WINDOW
    journal = _PagedJournal(total=window + 10, real_at=window + 5)
    monkeypatch.setattr(subprocess, "run", journal.run)
    (tmp_path / "cursor").write_text("s=0", encoding="utf-8")
    assert len(linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))) == window
    assert {"BLACKBOX_SPOOL_ID": "1-2-feedf00d"} in linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))


def test_a_timeout_part_way_keeps_the_pages_already_read(monkeypatch, tmp_path):
    journal = _PagedJournal(total=1200, real_at=10)
    calls = {"n": 0}

    def run(args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise subprocess.TimeoutExpired(args, kwargs.get("timeout") or 0)
        return journal.run(args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    (tmp_path / "cursor").write_text("s=0", encoding="utf-8")
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks is not None and {"BLACKBOX_SPOOL_ID": "1-2-feedf00d"} in marks


def test_a_look_cut_short_after_full_pages_says_it_is_not_complete(monkeypatch, tmp_path):
    """Verifier on 35f2f2c7ef: a page that times out after full pages ended the look with what it had,
    and the spool read that as a complete look (no could-not-tell). A flood slower than the window but
    faster than the time budget kept a real mark out of reach, unreported."""
    journal = _PagedJournal(total=5000, real_at=4000)
    calls = {"n": 0}

    def run(args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 3:
            raise subprocess.TimeoutExpired(args, kwargs.get("timeout") or 0)
        return journal.run(args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    (tmp_path / "cursor").write_text("s=0", encoding="utf-8")
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert len(marks) == 1000 and observe_platform.look_cut_short(marks)


def test_a_look_that_ends_on_a_short_page_is_complete(monkeypatch, tmp_path):
    monkeypatch.setattr(subprocess, "run", _PagedJournal(total=600, real_at=1).run)
    (tmp_path / "cursor").write_text("s=0", encoding="utf-8")
    assert not observe_platform.look_cut_short(linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor")))


def test_a_first_page_that_fails_with_the_journal_there_is_a_look_cut_short(monkeypatch, tmp_path):
    """Review nit on 22b7fd860f: a FIRST page that fails (journalctl ran, answered an error or timed
    out) returned None, read as "no journal here", and nothing was reported. Only a machine with no
    journalctl at all is "no journal"."""
    monkeypatch.setattr(subprocess, "run",
                        lambda args, **kwargs: subprocess.CompletedProcess(args, 1, stdout="", stderr="Failed to seek to cursor"))
    (tmp_path / "cursor").write_text("s=1", encoding="utf-8")
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks is not None and observe_platform.look_cut_short(marks)


def test_no_journalctl_at_all_is_no_journal(monkeypatch, tmp_path):
    def missing(args, **_kwargs):
        raise FileNotFoundError(args[0])
    monkeypatch.setattr(subprocess, "run", missing)
    (tmp_path / "cursor").write_text("s=1", encoding="utf-8")
    assert linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor")) is None


def test_a_missing_place_the_journal_says_was_set_is_a_look_cut_short(monkeypatch, tmp_path):
    """Review FIX FIRST on 41c89d1e42: the proof that a place was set is in the person's journal
    (a blackbox-hook-place entry), which no file removal reaches."""
    def run(args, **_kwargs):
        if "--identifier=blackbox-hook-place" in args:
            return subprocess.CompletedProcess(args, 0, stdout='{"MESSAGE": "Blackbox set its place"}\n', stderr="")
        return subprocess.CompletedProcess(args, 0, stdout='{"__CURSOR": "s=new"}\n', stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(linux_journal, "_send_placed", lambda: True)
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert observe_platform.look_cut_short(marks) and (tmp_path / "cursor").exists()


def test_a_first_place_ever_is_quiet_and_logged(monkeypatch, tmp_path):
    logged = []
    monkeypatch.setattr(subprocess, "run",
                        lambda args, **_kwargs: subprocess.CompletedProcess(args, 0, stdout="" if "--identifier=blackbox-hook-place" in args else '{"__CURSOR": "s=new"}\n', stderr=""))
    monkeypatch.setattr(linux_journal, "_send_placed", lambda: logged.append(1) or True)
    (tmp_path / "journald").write_text("", encoding="utf-8")
    monkeypatch.setattr(linux_journal, "JOURNAL_SOCKET", str(tmp_path / "journald"))
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks == [] and not observe_platform.look_cut_short(marks) and logged == [1]


def test_an_upgraded_machine_logs_its_place_once(monkeypatch, tmp_path):
    """Review FIX FIRST on 41c89d1e42: a machine whose cursor predates the placement entry never wrote
    one; it is logged at the next look (and once only), over journald's native socket."""
    import socket
    import tempfile
    folder = tempfile.mkdtemp(prefix="bbj", dir="/tmp")   # a short path: AF_UNIX names are short
    path = f"{folder}/s"
    journald = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    journald.bind(path)
    journald.settimeout(2)
    try:
        monkeypatch.setattr(linux_journal, "JOURNAL_SOCKET", path)
        shows = {"entry": False}   # the journal shows the entry once it has received it
        monkeypatch.setattr(subprocess, "run", lambda args, **_kwargs: subprocess.CompletedProcess(
            args, 0, stdout='{"MESSAGE": "placed"}\n' if shows["entry"] and "--identifier=blackbox-hook-place" in args else "", stderr=""))
        (tmp_path / "cursor").write_text("s=1", encoding="utf-8")
        linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
        assert b"SYSLOG_IDENTIFIER=blackbox-hook-place" in journald.recv(4096)
        shows["entry"] = True
        linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
        journald.setblocking(False)
        with pytest.raises(BlockingIOError):
            journald.recv(4096)
    finally:
        journald.close()
        os.remove(path)
        os.rmdir(folder)


def test_a_place_entry_the_journal_lost_is_logged_again_and_one_it_keeps_is_not(monkeypatch, tmp_path):
    """Review FIX FIRST on daa355f4e4: the placement entry can vanish on its own (journald's rotation and
    vacuum, sped up by a flood; a volatile journal at every reboot), and a note that it was logged then
    stopped it ever being logged again. Each look asks the journal and logs it again when it is gone."""
    shows = {"entry": False}
    sent = []
    monkeypatch.setattr(linux_journal, "_send_placed", lambda: sent.append(1) or True)
    (tmp_path / "journald").write_text("", encoding="utf-8")   # journald is here
    monkeypatch.setattr(linux_journal, "JOURNAL_SOCKET", str(tmp_path / "journald"))

    def run(args, **_kwargs):
        if "--identifier=blackbox-hook-place" in args:
            return subprocess.CompletedProcess(args, 0, stdout='{"MESSAGE": "placed"}\n' if shows["entry"] else "", stderr="")
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    (tmp_path / "cursor").write_text("s=1", encoding="utf-8")
    linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert sent == [1], "a place the journal does not show is logged"
    shows["entry"] = True
    linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert sent == [1], "a place the journal shows is not logged again"
    shows["entry"] = False   # rotated away, or a volatile journal after a reboot
    linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert sent == [1, 1], "the entry the journal lost is logged again"


def test_a_missing_place_with_a_journal_that_can_not_be_read_is_could_not_tell(monkeypatch, tmp_path):
    """Review nit (LES-159) on 78626d30d5: with no cursor, a journal that answered an error read as "no
    journal here" (None) and nothing was reported; only a machine with no journalctl is that."""
    monkeypatch.setattr(subprocess, "run",
                        lambda args, **_kwargs: subprocess.CompletedProcess(args, 1, stdout="", stderr="No journal files were opened"))
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert marks is not None and observe_platform.look_cut_short(marks)


def test_a_place_set_but_whose_history_can_not_be_asked_is_could_not_tell(monkeypatch, tmp_path):
    """The place was set, but asking whether one was set before failed: unknown takes the protective
    branch (LES-159), never a quiet first look."""
    def run(args, **_kwargs):
        if "--identifier=blackbox-hook-place" in args:
            return subprocess.CompletedProcess(args, 1, stdout="", stderr="failed")
        return subprocess.CompletedProcess(args, 0, stdout='{"__CURSOR": "s=new"}\n', stderr="")
    monkeypatch.setattr(subprocess, "run", run)
    marks = linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor"))
    assert observe_platform.look_cut_short(marks) and (tmp_path / "cursor").exists()


def test_no_journalctl_with_no_cursor_is_still_no_journal(monkeypatch, tmp_path):
    def missing(args, **_kwargs):
        raise FileNotFoundError(args[0])
    monkeypatch.setattr(subprocess, "run", missing)
    assert linux_platform.journal_marks("blackbox-hook", str(tmp_path / "cursor")) is None
