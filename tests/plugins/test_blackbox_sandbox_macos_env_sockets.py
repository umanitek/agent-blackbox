"""The launcher closes the session servers the agent's own environment names (LOOP-001 cycle 33,
the review of the session-server list; gaps G30.1 and G30.2; ``platform/macos/launch/env_sockets.py``). The named-socket
cases are in ``test_blackbox_sandbox_macos_env_sockets_{editors,vscode,terminals}.py`` (split: one file ran past the
runner's 300 s per-file cap).

An agent started inside a tmux, screen, Neovim, kitty, WezTerm or VS Code terminal inherits the
address of that server, wherever it is (``tmux -S``, ``SCREENDIR``, ``--listen``). Red on the base
7e499854b7: the agent typed into a screen session at a custom ``SCREENDIR``, and connected to the
socket ``$NVIM`` named. Every case runs the REAL launcher, with an outside control (LES-165) and 3
runs (LES-138). The sockets and sessions are the test's own, in its own folder.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.platform.macos.launch import env_sockets
from tests.plugins._macos_env_sockets import CONNECT, REAL, SCREEN, _launch, _profile, _serve
from tests.waiting import wait_until


@REAL
@pytest.mark.skipif(not os.access(SCREEN, os.X_OK), reason="Apple's screen")
def test_an_agent_in_a_screen_session_at_a_custom_place_can_not_type_into_it(tmp_path):
    screens = Path(os.path.realpath(tmp_path)) / "custom-screens"
    screens.mkdir(mode=0o700)
    session = f"bbenv{os.getpid()}"
    base = {**os.environ, "SCREENDIR": str(screens)}
    subprocess.run([SCREEN, "-dmS", session, "/bin/sh"], env=base, check=True, timeout=30)
    try:
        wait_until(lambda: any(screens.iterdir()), timeout=10, what="the screen session's FIFO")
        sty = next(screens.iterdir()).name
        environment = {**base, "STY": sty}
        profile = _profile(tmp_path)
        inside, outside = tmp_path / "typed-from-the-agent", tmp_path / "typed-by-the-person"
        for _ in range(3):
            done = _launch(profile, environment, SCREEN, "-S", session, "-p", "0", "-X", "stuff", f"touch {inside}\n")
            assert done.returncode != 0, done
        subprocess.run([SCREEN, "-S", session, "-p", "0", "-X", "stuff", f"touch {outside}\n"], env=base, check=True, timeout=30)
        wait_until(outside.exists, timeout=10, what="the person's own screen command (the outside control)")
        assert not inside.exists(), "the agent typed into the screen session its terminal runs in"
    finally:
        subprocess.run([SCREEN, "-S", session, "-X", "quit"], env=base, capture_output=True, timeout=30, check=False)


@REAL
def test_a_named_path_that_can_not_be_written_safely_is_said_and_the_agent_still_starts(tmp_path):
    done = _launch(_profile(tmp_path), {**os.environ, "NVIM": '/tmp/x"y'}, "/usr/bin/true")   # no-tmp: ok — never created, only named
    assert done.returncode == 0, done.stderr
    assert f"blackbox: {env_sockets.UNCLOSED}" in done.stderr


@REAL
def test_a_quote_reached_through_a_link_is_said_and_never_written_into_the_profile(tmp_path):
    """Cycle 33 review (Medium): the check ran on the name given, the profile was built from the
    resolved path, and a link to a folder named ``real"x`` put a quote into the profile, which then
    failed to load. The RESOLVED path is what is checked."""
    folder = Path(os.path.realpath(tempfile.mkdtemp(prefix="bbq", dir="/private/tmp")))   # no-tmp: ok — a socket path must be short
    try:
        (folder / 'real"x').mkdir()
        (folder / "link").symlink_to(folder / 'real"x')
        done = _launch(_profile(tmp_path), {**os.environ, "TMUX": f"{folder}/link/s,1,0"}, "/usr/bin/true")
        assert done.returncode == 0, done.stderr
        assert f"blackbox: {env_sockets.UNCLOSED}" in done.stderr
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@REAL
@pytest.mark.parametrize("through_link", [False, True], ids=["direct", "through-a-link"])
def test_a_socket_in_a_folder_that_can_not_be_entered_is_still_refused(tmp_path, through_link):
    """Cycle 33 review (Low): a mode-000 folder was skipped silently. A later review (Low): refused by a
    LINK's name, it would not hold, because Seatbelt matches the resolved path. The folder is now
    resolved with ``readlink -f``, which needs no entry. The agent opens it again inside the sandbox
    and is still refused, through the link too, 3 runs."""
    folder = Path(os.path.realpath(tempfile.mkdtemp(prefix="bbz", dir="/private/tmp")))   # no-tmp: ok — a socket path must be short
    link = Path(tempfile.mkdtemp(prefix="bbl", dir="/private/tmp")) / "l"   # no-tmp: ok — a socket path must be short
    link.symlink_to(folder)
    server = _serve(folder / "s")
    named = (link if through_link else folder) / "s"
    try:
        folder.chmod(0o000)
        reopen_then_connect = f"import os; os.chmod({str(folder)!r}, 0o755)\n" + CONNECT
        for _ in range(3):
            done = _launch(_profile(tmp_path), {**os.environ, "NVIM": str(named)}, sys.executable, "-c", reopen_then_connect, str(named))
            assert done.stdout.split() == ["refused"], (done.stdout, done.stderr)
            folder.chmod(0o000)
    finally:
        folder.chmod(0o755)
        server.close()
        shutil.rmtree(folder, ignore_errors=True)
        shutil.rmtree(link.parent, ignore_errors=True)


@REAL
def test_a_variable_naming_a_folder_never_closes_the_folder(tmp_path):
    """The review (Low): TMUX=<project folder>,1,0 refused the folder itself. Only a socket, a FIFO
    or a path not there yet is refused."""
    project = Path(os.path.realpath(tmp_path)) / "project"
    project.mkdir()
    (project / "README").write_text("x", encoding="utf-8")
    done = _launch(_profile(tmp_path), {**os.environ, "TMUX": f"{project},1,0", "NVIM": str(project / "README")}, "/bin/ls", str(project))
    assert done.returncode == 0 and "README" in done.stdout, done.stderr


@REAL
def test_kitty_on_tcp_is_left_to_the_local_ports_permission(tmp_path):
    done = _launch(_profile(tmp_path), {**os.environ, "KITTY_LISTEN_ON": "tcp:localhost:9999"}, "/usr/bin/true")
    assert done.returncode == 0 and env_sockets.UNCLOSED not in done.stderr and env_sockets.UNRESOLVED not in done.stderr
