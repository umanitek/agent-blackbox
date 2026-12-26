"""On a Linux server with no password dialog, a held weakening is confirmed from the person's own
terminal with their sudo password — never by the page or an agent (KI-659, design F9).

Linux round L1 (Ubuntu 24.04 server, core eb71c1d03c): turning Network Shield off answered 428,
and ``POST /api/approvals/confirm`` answered 403 "not confirmed" in 66 ms with no prompt at all —
``pkexec`` is not installed on a server, and no companion app runs on Linux. The person could only
edit config.yaml by hand.

KI-678 / KI-682 (Linux round L3, Ubuntu 24.04 and 22.04, core 6463038577): ``blackbox approve`` asked
and sudo took the password, yet it always said "Not confirmed" — the helper's install had made
``/var/lib/blackbox`` 0700, so the dashboard (the person) could not reach the proof root wrote, and
the unit tests had used a temp folder. Here the REAL script sudo runs builds the installed layout
(LES-155), over the helper's old 0700 folder, and every folder on the proof's path is checked by
mode for a person who is not root; the uninstall-side cleanup leaves nothing.
"""

from __future__ import annotations

import io
import os
import stat
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox import approvals
from plugins.blackbox.approvals import terminal
from plugins.blackbox.approvals.store import Approvals
from plugins.blackbox.detection.paths import guard_commands

from _fake_approvals import FakeApprovals, FakeChange, FakeOwner, sdk


def test_the_held_message_names_blackbox_approve_where_there_is_no_dialog(monkeypatch):
    from plugins.blackbox.dashboard import approval_routes
    monkeypatch.setattr(terminal.platform, "system", lambda: "Linux")
    monkeypatch.setattr(terminal.system_prompt, "available", lambda: False)
    assert terminal.needed() and "blackbox approve" in approval_routes.not_paired()
    monkeypatch.setattr(terminal.system_prompt, "available", lambda: True)
    assert not terminal.needed() and approval_routes.not_paired() == approval_routes.NOT_PAIRED


class Tty:
    """A terminal: what the person types, and what was shown (kept apart, as on a real one)."""

    def __init__(self, typed: str) -> None:
        self._typed, self.shown = io.StringIO(typed), io.StringIO()

    def readline(self) -> str:
        return self._typed.readline()

    def write(self, text: str) -> int:
        return self.shown.write(text)

    def flush(self) -> None:
        pass


def _store_with_one() -> tuple[Approvals, str]:
    store = Approvals()
    held = store.hold("/api/settings", b'{"x": 1}', ["Network Shield: off"])
    return store, held.id


def test_a_challenge_is_one_time_and_only_roots_proof_approves(tmp_path):
    store, request_id = _store_with_one()
    stale = store.challenge(request_id)
    nonce = store.challenge(request_id)   # a retry (FIX-0608, KI-709): a new challenge voids the earlier one
    assert stale and nonce and nonce != stale
    assert not store.confirm_from_terminal(request_id, lambda rid, n: n == stale), "only the newest challenge counts"
    nonce = store.challenge(request_id)
    folder = tmp_path / "approvals"
    folder.mkdir()
    (folder / request_id).write_text(nonce, encoding="utf-8")   # written by the person, not root
    (folder / str(os.getuid())).mkdir()
    (folder / str(os.getuid()) / request_id).write_text(nonce, encoding="utf-8")
    assert not store.confirm_from_terminal(request_id, lambda rid, n: terminal.proved(folder, rid, n)), "a user's file is no proof"
    assert store.waiting() and store.waiting()[0].approved_at is None


def _run_as_sudo(script: str, *args: str, sudo_uid: str | None = None) -> int:
    """*script* exactly as ``blackbox approve`` hands it to sudo (``sh -c <script> sh …``), with sudo's SUDO_UID."""
    env = {"PATH": "/usr/bin:/bin"}
    if sudo_uid is not None:
        env["SUDO_UID"] = sudo_uid
    return subprocess.run(["/bin/sh", "-c", script, "sh", *args], env=env, check=False).returncode


def _installed(tmp_path: Path) -> tuple[Path, Path]:
    """The helper's folder as its OLD install left it (0700, netd/ inside: Linux round L3)."""
    lib = tmp_path / "var-lib-blackbox"
    (lib / "netd").mkdir(parents=True)
    lib.chmod(0o700)
    (lib / "netd").chmod(0o700)
    return lib, lib / "approvals"


def _a_person_can_reach(path: Path, top: Path) -> bool:
    """Whether a user who is not the owner (the dashboard; root owns it all) can open *path*: every
    folder from *top* down needs others' search bit, the file others' read bit."""
    folders = [top, *[parent for parent in path.parents if top in parent.parents]]
    return all(os.lstat(folder).st_mode & 0o001 for folder in folders) and bool(os.lstat(path).st_mode & 0o004)


def test_the_proof_sudo_writes_is_reachable_by_the_person_on_the_installed_layout(monkeypatch, tmp_path):
    lib, base = _installed(tmp_path)
    store, request_id = _store_with_one()
    nonce = store.challenge(request_id)
    assert _run_as_sudo(terminal.WRITE_PROOF, str(base), request_id, nonce, sudo_uid=str(os.getuid())) == 0
    proof = base / str(os.getuid()) / request_id
    for folder in (lib, base, proof.parent):
        assert stat.S_IMODE(os.lstat(folder).st_mode) == terminal.FOLDER_MODE, folder
    assert stat.S_IMODE(os.lstat(proof).st_mode) == 0o644 and proof.read_text(encoding="ascii") == nonce
    assert stat.S_IMODE(os.lstat(lib / "netd").st_mode) == 0o700, "the helper's own folder stays private"
    assert _a_person_can_reach(proof, lib), "the dashboard, running as the person, must reach the proof (KI-678)"
    assert [entry.name for entry in proof.parent.iterdir()] == [request_id], "nothing half-written left beside it"
    real_lstat = os.lstat
    monkeypatch.setattr(terminal.os, "lstat", lambda path: _as_root(real_lstat(path)))
    assert terminal.proved(base, request_id, nonce) and not terminal.proved(base, request_id, "other")
    assert not terminal.proved(base, "../etc", nonce), "an id is never a path"
    assert not terminal.proved(base, request_id, nonce, uid=os.getuid() + 1), "another person's folder proves nothing for this one"
    assert store.confirm_from_terminal(request_id, lambda rid, n: terminal.proved(base, rid, n))
    assert store.consume("/api/settings", b'{"x": 1}'), "the exact held change may now go through, once"
    assert not store.confirm_from_terminal(request_id, lambda rid, n: terminal.proved(base, rid, n)), "single-use"


def test_the_cleanup_leaves_nothing_but_the_helpers_own_folder(tmp_path):
    lib, base = _installed(tmp_path)
    uid = str(os.getuid())
    assert _run_as_sudo(terminal.WRITE_PROOF, str(base), "abc123", "n0nce", sudo_uid=uid) == 0
    assert _run_as_sudo(terminal.REMOVE_PROOF, str(base), "abc123", sudo_uid=uid) == 0
    assert not base.exists() and sorted(entry.name for entry in lib.iterdir()) == ["netd"], "KI-682: no approvals/ left"
    (lib / "netd").rmdir()   # a machine without the helper: its folder goes too
    assert _run_as_sudo(terminal.WRITE_PROOF, str(base), "abc123", "n0nce", sudo_uid=uid) == 0
    assert _run_as_sudo(terminal.REMOVE_PROOF, str(base), "abc123", sudo_uid=uid) == 0
    assert not lib.exists()


@pytest.mark.parametrize("sudo_uid", [None, "", "1000/../0", "root"])
def test_the_person_is_named_only_by_sudos_own_uid(tmp_path, sudo_uid):
    _lib, base = _installed(tmp_path)
    assert _run_as_sudo(terminal.WRITE_PROOF, str(base), "abc123", "n0nce", sudo_uid=sudo_uid) != 0
    assert not base.exists()


def test_a_folder_others_may_write_proves_nothing(monkeypatch, tmp_path):
    _lib, base = _installed(tmp_path)
    assert _run_as_sudo(terminal.WRITE_PROOF, str(base), "abc123", "n0nce", sudo_uid=str(os.getuid())) == 0
    real_lstat = os.lstat
    monkeypatch.setattr(terminal.os, "lstat", lambda path: _as_root(real_lstat(path)))
    assert terminal.proved(base, "abc123", "n0nce")
    base.chmod(0o777)
    assert not terminal.proved(base, "abc123", "n0nce")


def _as_root(result: os.stat_result) -> os.stat_result:
    fields = list(result)
    fields[4] = 0   # st_uid
    return os.stat_result(fields)


def test_blackbox_approve_asks_on_the_terminal_and_proves_through_sudo():
    calls, engine = [], FakeApprovals([("abc123", ["DNS Shield: off"])])
    tty = Tty("y\n")
    code = approvals.approve_command.approve(engine, tty, run=lambda argv, _tty: calls.append(argv) or 0)
    assert code == 0 and engine.asked == [("challenge", "abc123"), ("confirm", "abc123")]
    # the folder is the command's own constant, never the engine's answer (root runs it)
    root = str(terminal.ROOT_FOLDER)
    assert calls[0] == ["-k"] and calls[1][:2] == ["/bin/sh", "-c"] and calls[1][-3:] == [root, "abc123", "n0nce"]
    assert calls[-2] == ["-n", "/bin/sh", "-c", terminal.REMOVE_PROOF, "sh", root, "abc123"]
    assert calls[-1] == ["-k"], "sudo forgets the password again"


def test_saying_no_proves_nothing():
    calls, engine = [], FakeApprovals([("abc123", ["x"])])
    assert approvals.approve_command.approve(engine, Tty("\n"), run=lambda argv, _tty: calls.append(argv) or 0) == 0
    assert calls == [] and engine.asked == []


def test_a_refused_confirmation_leaves_protection_on():
    tty = Tty("y\n")
    engine = FakeApprovals([("abc123", ["x"])], confirmed=False)
    assert approvals.approve_command.approve(engine, tty, run=lambda argv, _tty: 0) == 1
    assert "Not confirmed: protection stays on." in tty.shown.getvalue()


@pytest.mark.parametrize("command", ["blackbox approve", "hermes blackbox approve", "echo y | blackbox approve",
                                     "blackbox forget-agent my-bot", "hermes blackbox forget-agent my-bot",
                                     "echo y | blackbox  forget-agent my-bot"])
def test_an_agent_may_not_run_blackbox_approve_or_forget_agent(command):
    """approve and forget-agent (the re-trust of a developer's own agent) are the person's alone."""
    assert guard_commands.switches_off(command)


@pytest.mark.parametrize("command", ["blackbox status", "blackbox agents", "echo blackbox-forget-agent"])
def test_reading_commands_are_not_switches(command):
    assert not guard_commands.switches_off(command)


#: The child: a new session whose ONLY terminal is the pty (stdin/stdout are not it), then
#: `blackbox approve`'s own entry with the dashboard part replaced by one question on the terminal.
_CHILD = """
import fcntl, os, sys, termios
os.setsid()
fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.ioctl(fd, termios.TIOCSCTTY, 0)
from plugins.blackbox.approvals import approve_command as command
def approve(engine, tty, run=None):
    print("Approve this change? [y/N] ", end="", file=tty, flush=True)
    answer = tty.readline().strip()
    print(f"ANSWER={answer} FD={tty.fileno() >= 0}", file=tty, flush=True)
    return 0 if answer == "y" else 1
command.approve = approve
command._owner_client = lambda tty: type("Owner", (), {"approvals": None})()   # no engine in this test
sys.exit(command.cmd_approve(None))
"""


def _read_until(master: int, wanted: bytes, seconds: float = 20.0) -> bytes:
    import select
    import time
    seen, deadline = b"", time.monotonic() + seconds
    while wanted not in seen and time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], max(0.0, deadline - time.monotonic()))
        if not ready:
            break
        try:
            chunk = os.read(master, 4096)
        except OSError:   # Linux: the child closed its side
            break
        if not chunk:
            break
        seen += chunk
    return seen


def _drain_until_exit(master: int, child, seconds: float = 30.0) -> bytes:
    """Everything the child writes to its terminal until it exits. WHY keep reading: a process
    closing its terminal waits until what it wrote there is read (macOS drains a tty on close), so
    a test that stops reading and waits could hang the child it waits for."""
    import select
    import time
    seen, deadline = b"", time.monotonic() + seconds
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.1)
        chunk = b""
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:   # Linux: the child closed its side
                chunk = b""
            seen += chunk
        if child.poll() is not None and not chunk:   # exited, and nothing more to read
            break
    if child.poll() is None:
        child.kill()
    child.wait(timeout=5)
    return seen


@pytest.mark.skipif(os.name != "posix", reason="a pty")
def test_blackbox_approve_opens_a_real_terminal_and_reads_the_answer_typed_there():
    """KI-673 (Linux round L2): in the person's own SSH terminal `blackbox approve` said "needs your
    own terminal" and exited 2 — ``open('/dev/tty', 'r+')`` raises "not seekable" on EVERY
    terminal, and the fake tty of the tests above never opened one. Here a REAL pty is the child's
    controlling terminal (LES-153), and what is typed there is the answer."""
    import pty
    import subprocess
    import sys
    master, slave = pty.openpty()
    child = subprocess.Popen([sys.executable, "-c", _CHILD, os.ttyname(slave)], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=Path(__file__).resolve().parents[2])
    try:   # the slave stays open here until the end: closed before the child opens it, macOS ends the pty
        asked = _read_until(master, b"[y/N] ")
        assert b"Approve this change?" in asked, (asked, child.stdout.read() if child.poll() is not None else b"")
        os.write(master, b"y\n")
        shown = _drain_until_exit(master, child)
        assert child.returncode == 0, (shown, child.stdout.read())
        assert b"ANSWER=y FD=True" in shown
    finally:
        os.close(master)
        os.close(slave)
        if child.poll() is None:
            child.kill()


def test_blackbox_approve_says_so_when_the_engine_is_not_running_or_the_key_is_not_held(monkeypatch):
    """I4: the command reaches the engine only through the bundled SDK client's owner connection."""
    from plugins.blackbox.kernel import bundled_sdk
    sdk = bundled_sdk.client()
    command = approvals.approve_command
    agent_only = type("NoKey", (sdk.Client,), {"__init__": lambda self: None, "running": True, "scope": "agent"})()
    for client, words in ((type("Down", (), {"running": False, "why_not_running": "not running"})(), "Blackbox is not running"),
                          (agent_only, "needs Blackbox's owner key")):
        monkeypatch.setattr(sdk, "connect", lambda client=client, **_: client)
        tty = Tty("")
        assert command._owner_client(tty) is None and words in tty.shown.getvalue()


def test_under_a_hermes_profile_the_commands_reach_the_engine_of_the_main_home(tmp_path, monkeypatch, capsys):
    """Hermes runs a named profile with HERMES_HOME=<root>/profiles/<name>; the plugin's one engine for every profile
    lives in <root>/blackbox (``constants.blackbox_home``), and its record names the port it took. ``blackbox
    approve`` and ``blackbox status`` connect to THAT engine — the one this install runs — not to whatever answers
    on the default port."""
    import importlib
    import json
    import shutil
    import socket

    from plugins.blackbox import cli
    from plugins.blackbox.kernel import bundled_sdk
    testing = importlib.import_module(bundled_sdk.client().__name__ + ".testing")
    root = tmp_path / "hermes-root"
    (root / "profiles" / "work").mkdir(parents=True)
    main_home = root / "blackbox"
    main_home.mkdir(mode=0o700)
    with socket.socket() as probe:   # a port nothing listens on: the default port is never asked
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setenv("BLACKBOX_PORT", str(closed_port))
    monkeypatch.setenv("HERMES_HOME", str(root / "profiles" / "work"))
    with testing.FakeEngine() as engine:
        for name in ("engine.json", "dashboard-change.key"):   # the engine runs from the main home
            shutil.copy2(engine.home / name, main_home / name)
        assert json.loads((main_home / "engine.json").read_text(encoding="utf-8"))["port"] == engine.port
        tty = Tty("")
        bb = approvals.approve_command._owner_client(tty)
        assert bb is not None and bb.running and bb.scope == "owner", tty.shown.getvalue()
        assert cli._print_engine() is not None and "engine:            running, version" in capsys.readouterr().out


def test_a_held_stop_is_confirmed_through_the_engine_sdk_by_default(monkeypatch):
    """Regression (FIX-1118): blackbox stop's DEFAULT confirmation is blackbox approve over the owner client's own
    approvals; then the Stop, sent again, applies once. Start applies at once, and directly when no engine answers."""
    command = approvals.stop_command
    engine = FakeApprovals([("abc123", ["Stop Blackbox"])])
    held = FakeChange(False, sdk.models.ProtectionState(stopped=True, since=1.0))
    owner = FakeOwner(held, approvals=engine)
    monkeypatch.setattr(approvals.approve_command, "_sudo", lambda argv, tty: 0)
    tty = Tty("y\n")
    assert command.stop(tty, bb=owner) == 0 and held.waited and owner.sent == [("stopped", True)]
    assert engine.asked == [("challenge", "abc123"), ("confirm", "abc123")] and "Blackbox is stopped" in tty.shown.getvalue()
    declined = FakeChange(False, sdk.models.ProtectionState(stopped=True))
    assert command.stop(Tty("n\n"), bb=FakeOwner(declined, approvals=FakeApprovals([("abc123", ["x"])]))) == 1
    assert not declined.waited
    started = []
    monkeypatch.setattr(command.protection_log, "start_protection", lambda by: started.append(by))
    down = type("Down", (), {"running": False, "why_not_running": "not running"})()
    assert command.start(bb=down) == 0 and started == ["terminal"]   # protection never waits for a running engine


def test_an_engine_older_than_the_sdk_is_said_plainly_never_a_crash(monkeypatch):
    """The Linux live proof (HIGH): connect() raises EngineTooOld for an engine older than the bundled SDK; every
    command through the SDK says so in plain words — approve/stop/accept-listing/forget-agent and status — and sync
    syncs here, as it does with no engine."""
    from plugins.blackbox import cli
    from plugins.blackbox.kernel import bundled_sdk
    from plugins.blackbox.sync.background import person
    sdk = bundled_sdk.client()

    def too_old(**_):
        raise sdk.errors.EngineTooOld("this SDK needs Blackbox 9.9.9 or newer; you have 1.0.0")

    monkeypatch.setattr(sdk, "connect", too_old)
    tty = Tty("")
    assert approvals.approve_command._owner_client(tty) is None and "older" in tty.shown.getvalue()
    assert cli._print_engine() is None
    assert person._through_engine(type("Args", (), {"timeout": 5, "require_rules": False})()) is None


def test_a_proof_file_out_of_ascii_proves_nothing_and_never_raises(monkeypatch, tmp_path):
    """BB-150: the proof was read with ``errors="replace"`` and compared as text, so a byte outside ASCII became
    U+FFFD and ``compare_digest`` raised. It is compared as bytes now (``kernel.secret_compare``)."""
    _lib, base = _installed(tmp_path)
    store, request_id = _store_with_one()
    nonce = store.challenge(request_id)
    folder = base / str(os.getuid())
    folder.mkdir(parents=True)
    (folder / request_id).write_bytes(b"\xff" * len(nonce))
    monkeypatch.setattr(terminal, "_root_folder", lambda path: True)
    real_lstat = os.lstat
    monkeypatch.setattr(terminal.os, "lstat", lambda path: _as_root(real_lstat(path)))
    assert terminal.proved(base, request_id, nonce) is False
