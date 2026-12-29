"""The servers that run what they are sent in the person's own session, closed in each macOS agent
sandbox (LOOP-001 cycle 30, row N5 "typing into the terminal": the route besides TIOCSTI). Rendered in
the never-list by :mod:`.profile`.

A terminal multiplexer, an editor server or a terminal's remote control runs what a client sends it in
the person's session, OUTSIDE the sandbox. Probed on macOS 27.2.1 (2026-12-13): inside a Blackbox
profile, ``/usr/bin/screen -X stuff 'touch …⏎'`` (Apple ships GNU screen) typed the command into a
screen window, and it ran there. Linux closes the same servers (``platform/linux/profile``
``SESSION_SERVER_PLACES``, round 7 L-B1). The places here are each server's macOS default: ``/tmp`` is
``/private/tmp``, and ``$TMPDIR`` is the person's ``/private/var/folders/<a>/<b>/T``.

Each place and everything under it is refused to read, write and connect. A server keeps a FIFO
(Apple's screen) or a socket there, so a ``network-outbound`` rule alone would miss the FIFO. Its cost:
an agent can not start or reach a multiplexer at its default place, though one it starts with a
socket of its own (``tmux -S <file>``, ``SCREENDIR``) works.

A local database is closed the same way at its socket file in ``/tmp`` (:data:`DATABASE_SOCKETS`): "Services on this Mac"
closes its port, and the person opens it by listing that port, never through the file. A database an agent starts for its
own tests needs a socket folder of its own (Postgres' ``-k``) or a port. Not covered: a database set up to keep its
socket elsewhere.

Usage::

    session_server_lines("/Users/me")   # ['(deny file-read* file-write* (regex #"^/private/tmp/tmux-[^/]*(/|$)") …)', '(deny network-outbound …)']
"""

from __future__ import annotations

from typing import Iterable

from .sbpl import glob_body, tagged

#: The person's ``$TMPDIR`` as a pattern: per-user, under ``/private/var/folders``.
TMPDIR = "/private/var/folders/*/*/T"
#: Each server's default place on macOS (``{home}``: the person's home; ``{tmpdir}``: :data:`TMPDIR`).
#: GNU screen: Apple's in ``$TMPDIR/.screen`` (FIFOs), Homebrew's in ``/tmp/screens`` or
#: ``/tmp/uscreens``. tmux: ``/tmp/tmux-<uid>``, or ``$TMUX_TMPDIR``, usually ``$TMPDIR``. zellij:
#: ``/tmp/zellij-<uid>`` (macOS has no runtime folder), or ``$TMPDIR``. Neovim and Emacs in
#: ``$TMPDIR``. kitty's remote control in ``/tmp``, WezTerm's in ``~/.local/share/wezterm``,
#: iTerm2's Python API in its Application Support folder.
#: WHY NOT VS Code's IPC and git sockets (``$TMPDIR/vscode-ipc-*.sock``, which Linux closes): Cursor
#: and Windsurf run INSIDE this profile (``apps.py``) and make those sockets for their own terminal
#: and git prompts, and a path does not say whether the editor that made one is sandboxed. Closing
#: them would break the sandboxed editors. An agent started from an unsandboxed VS Code's terminal
#: has that editor's sockets refused by the launcher, read from its own environment (:mod:`.launch.env_sockets`).
SESSION_SERVER_PLACES = (
    "{tmpdir}/.screen", "/private/tmp/screens", "/private/tmp/uscreens", "{home}/.screen",   # no-tmp: ok — servers' own places
    "/private/tmp/tmux-*", "{tmpdir}/tmux-*", "/private/tmp/zellij-*", "{tmpdir}/zellij-*",   # no-tmp: ok — servers' own places
    "{tmpdir}/nvim.*", "{tmpdir}/emacs*", "/private/tmp/emacs*",   # no-tmp: ok — servers' own places
    "/private/tmp/kitty*", "{tmpdir}/kitty*", "{home}/.local/share/wezterm",   # no-tmp: ok — servers' own places
    "{home}/Library/Application Support/iTerm2/private",
)
KIND = "session-server"
#: The local databases' default socket files on macOS: Postgres' (with its lock file), MySQL's (the X protocol's and one per port
#: too), MariaDB's (MySQL's name by default, its own where set), MongoDB's. The names only: anything else in ``/tmp`` stays the agent's to use.
DATABASE_SOCKETS = ("/private/tmp/.s.PGSQL.*", "/private/tmp/mysql*.sock", "/private/tmp/mariadb*.sock",   # no-tmp: ok — servers' own places
                    "/private/tmp/mongodb-*.sock")   # no-tmp: ok — servers' own places
DATABASE_KIND = "local-database"


def session_server_lines(home: str) -> list[str]:
    """Every :data:`SESSION_SERVER_PLACES` entry for the person at *home*, and everything under it,
    refused to read, write (a FIFO) and connect to (a socket), named ``blackbox:session-server`` in
    the log."""
    return _closed([place.format(home=home, tmpdir=TMPDIR) for place in SESSION_SERVER_PLACES], KIND)


def database_socket_lines() -> list[str]:
    """Every :data:`DATABASE_SOCKETS` file refused the same way, named ``blackbox:local-database``. WHY its file too, not only
    the connect: a socket moved or linked to another name answers there."""
    return _closed(DATABASE_SOCKETS, DATABASE_KIND)


def _closed(places: Iterable[str], kind: str) -> list[str]:
    regexes = [_place_regex(place) for place in places]
    return tagged(["(deny file-read* file-write* file-link\n  " + "\n  ".join(f"(regex {regex})" for regex in regexes) + ")",
                   "(deny network-outbound\n  " + "\n  ".join(f"(remote unix-socket (regex {regex}))" for regex in regexes) + ")"],
                  kind)


def _place_regex(place: str) -> str:
    """*place* (a glob, ``*`` within one path part) and everything under it, as a Seatbelt regex."""
    return '#"^' + glob_body(place) + '(/|$)"'
