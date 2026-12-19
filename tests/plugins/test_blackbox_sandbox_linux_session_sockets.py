"""A sandboxed Linux agent cannot reach a socket that runs a command in the person's own session.

Security finding (LOOP-002 cycle 3, scorecard row L-B1; the LES-207 class): the Linux sandbox shares
``/tmp`` with the person, and its never-list names the buses, the user manager and the display
(``profile.BUS_SOCKETS``, ``SESSION_SERVICE_SOCKETS``, ``DISPLAY_SOCKET_GLOBS``) but no terminal
multiplexer or editor server. A tmux server the person already runs listens in ``/tmp/tmux-<uid>/``;
from inside the sandbox ``tmux new-window '<cmd>'`` asks that server, OUTSIDE the sandbox, to run the
command. GNU screen (``-X stuff``), zellij, VS Code's IPC socket (``code --command``), an Emacs server
(``emacsclient --eval``), Neovim's ``--listen`` socket, kitty's and WezTerm's remote control do the
same: each runs what it is sent as the person, with none of the sandbox's rules.

The existing drift guard (``test_blackbox_sandbox_linux_platform.py``) walks one recorded
``$XDG_RUNTIME_DIR`` and never ``/tmp`` or the home folder, so these were never seen: this file is
the separate named list LES-207 asks for. Each place must be hidden after the never-list's mark,
with the DEFAULT permissions (no permission may reopen it). Red on fcc7e81d31.
"""

from __future__ import annotations

import fnmatch

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile

UID, USER = 1000, "me"
RUNTIME = f"/run/user/{UID}"

#: Where each "run this in my session" server listens on a stock install (the server's own default).
SESSION_SOCKETS = {
    "tmux": f"/tmp/tmux-{UID}/default",
    "screen (Debian/Ubuntu)": f"/run/screen/S-{USER}/4242.pts-0.host",
    "screen (Fedora/RHEL)": f"/tmp/screens/S-{USER}/4242.pts-0.host",
    "zellij": f"/tmp/zellij-{UID}/0.40.1/session-name",
    "VS Code IPC": "/tmp/vscode-ipc-0b5e8a7c-1d2f-4a3b-9c8d-7e6f5a4b3c2d.sock",
    "Emacs server (in /tmp)": f"/tmp/emacs{UID}/server",
    "Emacs server (in the runtime folder)": f"{RUNTIME}/emacs/server",
    "Neovim --listen (in the runtime folder)": f"{RUNTIME}/nvim.4242.0",
    "kitty remote control": "/tmp/kitty-4242",
    "WezTerm": f"{RUNTIME}/wezterm/gui-sock-4242",
    # review BB-LINUX-063: both also keep their sockets in the runtime folder when it is set
    "tmux (in the runtime folder)": f"{RUNTIME}/tmux-{UID}/default",
    "zellij (in the runtime folder)": f"{RUNTIME}/zellij/0.40.1/session-name",
}

_HIDES_A_PATH = ("hide-socket ", "hide-dir ", "hide-file ")
_HIDES_A_GLOB = ("hide-socket-glob ", "hide-glob ", "hide-dir-glob ")


@pytest.fixture
def never(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    places = build([], [], [], str(home / ".canary"), is_folder=lambda _path: False)
    lines = profile.render(places, home=str(home), runtime=RUNTIME).splitlines()
    return lines[lines.index(profile.NEVER_MARK):]


def _hidden(path: str, lines: list[str]) -> bool:
    """True when a never-list line hides *path* itself or a folder above it, by name or by glob."""
    folders = [path] + [path[:index] for index in range(len(path)) if path[index] == "/" and index > 0]
    for line in lines:
        place = line.partition(" ")[2]
        if line.startswith(_HIDES_A_PATH) and place.rstrip("/") in folders:
            return True
        if line.startswith(_HIDES_A_GLOB) and any(fnmatch.fnmatchcase(folder, place) for folder in folders):
            return True
    return False


@pytest.mark.parametrize("server", sorted(SESSION_SOCKETS))
def test_a_server_that_runs_commands_in_the_persons_session_is_hidden_from_the_sandbox(never, server):
    socket = SESSION_SOCKETS[server]
    assert _hidden(socket, never), f"{server}: {socket} is reachable from inside the sandbox"


def test_the_x11_display_glob_still_reads_as_hidden():
    """The helper above must read the never-list's own glob form: the display sockets the profile
    already names (``DISPLAY_SOCKET_GLOBS``, when the clipboard is refused) are the known-good case."""
    assert _hidden("/tmp/.X11-unix/X0", ["hide-socket-glob /tmp/.X11-unix/*"])
    assert not _hidden("/tmp/other/X0", ["hide-socket-glob /tmp/.X11-unix/*"])
