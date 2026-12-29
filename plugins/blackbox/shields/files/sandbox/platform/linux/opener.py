"""Opening a web link or a file in an app FOR a sandboxed agent, outside the sandbox (sandbox
permissions ``open-links`` / ``open-apps``), run by Blackbox's broker: ``xdg-open <url>`` and
``gio launch <app.desktop> <files>`` with a fixed argv and a clean environment that keeps only
what reaches the person's desktop session. Inside the sandbox the session bus is hidden, so only
the broker's checked requests reach the desktop.

Apps are desktop entries (``<data dir>/applications/<id>.desktop``, the XDG data folders). Never
opened: an entry root does not hold (``kernel.root_owned``: the entry and every folder above it
— the person's own ``~/.local/share/applications`` is the agent's to write, and an entry's ``Exec``
runs outside the sandbox); an entry that runs commands or drives other apps — a terminal (``Terminal=true``, the
``TerminalEmulator`` category, or a known terminal's name: :data:`APP_DRIVER_APPS`).

With the sandbox permission ``user-apps`` allowed (block by default; the caller decides),
:func:`find_person_app` also finds an entry the PERSON installed (``~/.local/share/applications``,
their own Flatpak exports): owned by the person or root, with every folder above it, nobody else
able to write any of it, resolving inside the person's own data folder or the folder it was found
in (never a link out), and never an app driver.

A machine with no desktop session (a server over ssh) has nothing to open with: the broker answers
that the person opens it themselves.

Usage::

    find_app("org.gnome.Evince")                  # "/usr/share/applications/org.gnome.Evince.desktop"
    open_url("https://github.com/login/device")
    open_with("/usr/share/applications/org.gnome.Evince.desktop", ["/home/me/shop/a.pdf"])
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from typing import Sequence

from ......kernel.root_owned import held_by, held_by_root, person_or_root

TIMEOUT_SECONDS = 10
MAX_ENTRY_BYTES = 64 * 1024
#: The desktop session's variables the opener needs (nothing else of the dashboard's environment).
SESSION_VARIABLES = ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "XDG_DATA_DIRS",
                     "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE")
NO_DESKTOP = "this machine has no desktop session for Blackbox to open it in; open it yourself"
#: Apps that run commands or drive other apps: opening one hands the agent a way out of the sandbox.
APP_DRIVER_APPS = frozenset({"gnome-terminal", "org.gnome.terminal", "org.gnome.console", "org.gnome.ptyxis", "konsole",
                             "org.kde.konsole", "xterm", "uxterm", "kitty", "alacritty", "wezterm", "org.wezfurlong.wezterm",
                             "ghostty", "com.mitchellh.ghostty", "tilix", "com.gexperts.tilix", "terminator", "xfce4-terminal",
                             "foot", "guake", "yakuake", "warp", "dev.warp.warp", "tabby", "hyper", "lxterminal",
                             "mate-terminal", "qterminal", "st", "urxvt", "rxvt-unicode", "cool-retro-term", "blackbox",
                             "com.raggesilver.blackbox", "org.gnome.settings", "gnome-control-center", "systemsettings",
                             "org.kde.systemsettings"})


def data_dirs(home: str = "") -> list[str]:
    """The XDG data folders, the person's own first."""
    home = home or os.path.expanduser("~")
    own = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    shared = (os.environ.get("XDG_DATA_DIRS") or "/usr/local/share:/usr/share").split(":")
    return list(dict.fromkeys([own, *[folder for folder in shared if folder.startswith("/")],
                               "/var/lib/flatpak/exports/share", os.path.join(home, ".local/share/flatpak/exports/share")]))


def _entry(path: str) -> dict[str, str]:
    """The ``[Desktop Entry]`` keys of a desktop file (the first group only)."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            text = handle.read(MAX_ENTRY_BYTES)
    except OSError:
        return {}
    keys: dict[str, str] = {}
    group = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("["):
            if group:
                break
            group = line
        elif group == "[Desktop Entry]" and "=" in line:
            key, value = line.split("=", 1)
            keys.setdefault(key.strip(), value.strip())
    return keys


def _usable(path: str) -> str:
    """*path* resolved when it is an app the broker may start: root holds the entry (see the module
    doc) and it is no app driver; "" otherwise."""
    real = os.path.realpath(path)
    return real if held_by_root(real) and not is_driver(real) else ""


def find_app(name: str, folders: Sequence[str] = ()) -> str:
    """The desktop entry for *name* — its id (``org.gnome.Evince``, with or without ``.desktop``) or
    its shown name (``Document Viewer``, case ignored) —, "" when none, when it is an app driver, or
    when root does not hold it (an entry in the person's own data folder never counts)."""
    wanted = os.path.basename(name.strip()).removesuffix(".desktop")
    if not wanted or wanted.lower() in APP_DRIVER_APPS:
        return ""
    candidates = []
    for folder in folders or data_dirs():
        apps = os.path.join(folder, "applications")
        path = os.path.join(apps, wanted + ".desktop")
        usable = _usable(path) if os.path.isfile(path) else ""
        if usable:
            return usable
        if os.path.isdir(apps):
            candidates += [os.path.join(apps, entry) for entry in sorted(os.listdir(apps)) if entry.endswith(".desktop")]
    named = (path for path in candidates if _entry(path).get("Name", "").lower() == wanted.lower())
    return next((usable for usable in map(_usable, named) if usable), "")


#: Programs that run whatever they are handed: an entry the PERSON'S folder holds (which an agent
#: may have written) is never started through one — its ``Exec`` would be the agent's own command.
#: Plain wrappers (``env``, ``setsid``, ``nice``) are not listed: every word is read, so the program behind one is.
COMMAND_RUNNERS = frozenset({"sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox", "xargs", "perl", "ruby",
                             "node", "nodejs", "deno", "bun", "lua", "php", "awk", "gawk", "systemd-run", "gtk-launch",
                             "dex", "gio", "xdg-open", "exo-open", "script", "dbus-send", "gdbus", "busctl", "flatpak-spawn"})


def _exec_names(entry: dict[str, str]) -> set[str]:
    """Every program an entry's ``Exec`` line names, lower-cased without its folder: each word
    (so the program behind ``env`` / ``setsid`` / ``flatpak run`` counts, not only the first) and
    the value of an option (``--command=xterm``). Field codes (``%U``) and options name nothing."""
    try:
        words = shlex.split(entry.get("Exec", ""))
    except ValueError:   # an unbalanced quote: read the words as written
        words = entry.get("Exec", "").split()
    names = set()
    for word in words:
        value = word.partition("=")[2] if word.startswith("-") else word
        if value and not value.startswith("%"):
            names.add(os.path.basename(value.rstrip("/")).lower())
    return names


def _person_usable(path: str, folder: str, home: str) -> str:
    real = os.path.realpath(path)
    own_data = os.path.realpath(os.path.join(home, ".local", "share"))
    inside = any(real.startswith(root.rstrip("/") + "/") for root in (os.path.realpath(folder), own_data))
    return real if inside and held_by(real, owners=person_or_root()) and not is_driver(real, persons_own=True) else ""


def find_person_app(name: str, folders: Sequence[str] = ()) -> str:
    """The desktop entry for *name* (its id or its shown name, as :func:`find_app`) that the person
    installed, or that root holds (see the module doc); "" when none or when it is not safe to start."""
    wanted = os.path.basename(name.strip()).removesuffix(".desktop")
    if not wanted or wanted.lower() in APP_DRIVER_APPS:
        return ""
    home = os.path.expanduser("~")
    candidates: list[tuple[str, str]] = []
    for folder in folders or data_dirs(home):
        apps = os.path.join(folder, "applications")
        path = os.path.join(apps, wanted + ".desktop")
        usable = _person_usable(path, folder, home) if os.path.isfile(path) else ""
        if usable:
            return usable
        if os.path.isdir(apps):
            candidates += [(os.path.join(apps, entry), folder) for entry in sorted(os.listdir(apps)) if entry.endswith(".desktop")]
    named = ((path, folder) for path, folder in candidates if _entry(path).get("Name", "").lower() == wanted.lower())
    return next((usable for usable in (_person_usable(path, folder, home) for path, folder in named) if usable), "")


def is_driver(app_path: str, persons_own: bool = False) -> bool:
    """True for a terminal or another app that runs commands (see the module doc): by its flags,
    its category, its id, or ANY program its ``Exec`` names (``env xterm``, ``setsid kitty``,
    ``flatpak run --command=foot …`` — only the first word was read, security review 2026-12-03).
    *persons_own*: the entry is in the person's own folder, where an agent may have written it —
    then also one whose ``Exec`` goes through a shell, an interpreter or another launcher
    (:data:`COMMAND_RUNNERS`), names a Python, or is started over D-Bus (``DBusActivatable``: its
    ``Exec`` is not what runs)."""
    entry = _entry(app_path)
    stem = os.path.basename(app_path).removesuffix(".desktop").lower()
    names = _exec_names(entry)
    categories = entry.get("Categories", "").split(";")
    if (entry.get("Terminal", "").lower() == "true" or "TerminalEmulator" in categories or stem in APP_DRIVER_APPS
            or names & APP_DRIVER_APPS):
        return True
    return persons_own and (bool(names & COMMAND_RUNNERS) or any(name.startswith(("python", "pypy")) for name in names)
                            or entry.get("DBusActivatable", "").lower() == "true" or not names)


def _environment() -> dict[str, str]:
    env = {"HOME": os.path.expanduser("~"), "USER": os.environ.get("USER", ""), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    env.update({name: os.environ[name] for name in SESSION_VARIABLES if os.environ.get(name)})
    if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
        raise OSError(NO_DESKTOP)
    return env


def _run(argv: list[str]) -> int:
    env = _environment()
    if not shutil.which(argv[0], path=env["PATH"]):
        raise OSError(f"{argv[0]} is not installed here")
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=TIMEOUT_SECONDS, check=False)
    return done.returncode


def open_url(url: str) -> int:
    """Opens *url* (checked by the caller: http / https) in the person's browser; the exit code."""
    return _run(["xdg-open", url])


def open_with(app_path: str, files: Sequence[str]) -> int:
    """Opens *files* (checked by the caller) with the desktop entry at *app_path*; the exit code."""
    return _run(["gio", "launch", app_path, *files])


#: What a folder opens in, for the words the agent is told.
FOLDER_OPENER = "your file manager"


def open_folder(path: str) -> int:
    """Shows the folder *path* (checked by the caller) in the person's file manager — the twin of
    macOS's Finder (BB-LINUX-047): ``gio open`` on a folder opens the desktop's folder handler."""
    return _run(["gio", "open", path])


__all__ = ["APP_DRIVER_APPS", "FOLDER_OPENER", "NO_DESKTOP", "SESSION_VARIABLES", "data_dirs", "find_app", "find_person_app", "is_driver", "open_folder",
           "open_url", "open_with"]
