"""The macOS agent sandbox can not drive the person's terminal multiplexers and editor servers
(LOOP-001 cycle 30, row N5 "typing into the terminal": the route besides TIOCSTI;
``platform/macos/session_servers.py``).

A server like GNU screen (Apple ships it at /usr/bin/screen), tmux, zellij or an editor's server runs
what a client sends it in the person's session, outside the sandbox. Red on the base afde78e219: inside
a Blackbox profile, ``screen -X stuff 'touch …⏎'`` typed the command into the screen window and it ran.
The sessions here are the test's own, started in a folder the test owns, which stands in for
``$TMPDIR``. The person's screen, and their real ``$TMPDIR``, are never touched.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile, session_servers
from tests.waiting import wait_until

SCREEN = "/usr/bin/screen"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK) or not os.access(SCREEN, os.X_OK),
                          reason="a real Seatbelt sandbox and Apple's screen need macOS")


def _profile(tmp_path) -> Path:
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    return path


def _stuff(session: str, command: str, environment: dict, sandbox: Path | None = None):
    argv = [SCREEN, "-S", session, "-p", "0", "-X", "stuff", command + "\n"]
    if sandbox:
        argv = [macos_profile.SANDBOX_EXEC, "-f", str(sandbox), *argv]
    return subprocess.run(argv, env=environment, capture_output=True, text=True, timeout=30, check=False)


@REAL
@pytest.mark.parametrize("run", range(3))   # a real sandbox rule is proven by repeated runs (LES-138)
def test_a_sandboxed_agent_can_not_type_into_a_screen_session(tmp_path, monkeypatch, run):
    person_tmp = Path(os.path.realpath(tmp_path)) / "T"
    screens = person_tmp / ".screen" / "S-person"
    screens.mkdir(parents=True)
    screens.chmod(0o700)
    monkeypatch.setattr(session_servers, "TMPDIR", str(person_tmp))   # the test's folder stands in for $TMPDIR
    profile = _profile(tmp_path)
    environment = {**os.environ, "SCREENDIR": str(screens)}
    session = f"bbtest{os.getpid()}x{run}"
    subprocess.run([SCREEN, "-dmS", session, "/bin/sh"], env=environment, check=True, timeout=30)
    try:
        wait_until(lambda: any(screens.iterdir()), timeout=10, what="the screen session's FIFO")
        inside, outside = tmp_path / "typed-from-the-sandbox", tmp_path / "typed-by-the-person"
        refused = _stuff(session, f"touch {inside}", environment, sandbox=profile)
        assert refused.returncode != 0 and "not permitted" in (refused.stdout + refused.stderr), refused
        _stuff(session, f"touch {outside}", environment)
        wait_until(outside.exists, timeout=10, what="the person's own screen command (the outside control)")
        assert not inside.exists(), "the sandboxed agent typed into the person's screen session"
    finally:
        subprocess.run([SCREEN, "-S", session, "-X", "quit"], env=environment, capture_output=True, timeout=30, check=False)


@pytest.mark.skipif(sys.platform != "darwin", reason="the person's $TMPDIR is macOS's")
def test_apple_screen_s_own_default_folder_is_a_refused_place():
    """Apple's screen keeps its sessions in ``$TMPDIR/.screen`` (measured on macOS 27.2.1: ``screen -ls``
    says "No Sockets found in $TMPDIR/.screen"). The ``$TMPDIR`` pattern matches THIS Mac's real
    per-user folder. Screen is not run here: ``screen -ls`` would make that folder in the person's
    real ``$TMPDIR``, so the folder comes from ``getconf DARWIN_USER_TEMP_DIR``, which makes nothing."""
    person_tmp = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True, timeout=30, check=True).stdout.strip()
    folder = os.path.realpath(person_tmp) + "/.screen"   # the real per-user folder: the runner's $TMPDIR is its own
    lines = session_servers.session_server_lines(os.path.realpath(os.path.expanduser("~")))
    patterns = [re.compile(body.replace('\\"', '"')) for body in re.findall(r'\(regex #"(.*?)"\)', lines[0])]
    assert any(pattern.search(folder + "/S-person/1.probe") for pattern in patterns), (folder, patterns)


def test_every_place_is_closed_to_files_and_connects_in_the_never_list():
    text = macos_profile.render(build([], [], [], "/x/canary"))
    never = text[text.index(macos_profile.NEVER_MARK):]
    for line in session_servers.session_server_lines(os.path.realpath(os.path.expanduser("~"))):
        assert line in never
        assert line.count("(regex ") == len(session_servers.SESSION_SERVER_PLACES)
        assert f"blackbox:{session_servers.KIND}" in line


def test_a_sandboxed_editor_keeps_its_own_vscode_sockets():
    """Cursor and Windsurf run inside this profile and make ``$TMPDIR/vscode-ipc-*.sock`` and
    ``vscode-git-*.sock`` for their own terminal and git prompts. The place list must not close them
    (cycle 30 review)."""
    lines = session_servers.session_server_lines("/Users/me")
    patterns = [re.compile(body.replace('\\"', '"')) for body in re.findall(r'\(regex #"(.*?)"\)', lines[0])]
    for own in ("vscode-ipc-0a1b.sock", "vscode-git-0a1b.sock"):
        assert not any(pattern.search(f"/private/var/folders/ab/cd/T/{own}") for pattern in patterns), own
    assert any(pattern.search("/private/tmp/zellij-501/0.1/session") for pattern in patterns), "zellij's macOS default"   # no-tmp: ok — zellij's own place
