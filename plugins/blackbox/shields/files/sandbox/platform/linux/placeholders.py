"""Empty placeholders for the startup places that do not exist yet (design "Linux deep layers"
§1.3, founder decision F1). A mount needs something to cover, so a place missing when an agent
starts is NOT closed inside — and an agent could create ``~/.config/systemd/user/evil.service``.
Blackbox therefore creates, in the person's home only:

* every missing startup FOLDER (empty, mode 0700) — an empty folder starts nothing — and every
  missing Hermes plugins folder (the root's, the profile in use's, each existing profile's): Hermes
  imports plugin code from them outside the sandbox, and an empty one loads nothing;
* the missing startup FILES whose empty form is a no-op (:data:`NOOP_FILES`: zsh's files,
  ``.bashrc``, ``.bash_logout``, ``.xprofile``, ``.xsessionrc``, ``.pam_environment``, the
  authorized-keys files), and the run-later settings files DEC-080 refuses
  (``persistence_places.RUN_LATER_SETTINGS``: git's ``~/.gitconfig`` and ``~/.config/git/config`` —
  an empty one sets nothing; round 6, BB-LINUX-PENDING-d27ea0: a missing ``~/.gitconfig`` was
  CREATED inside with ``core.pager = sh -c id``);
* the missing startup files whose mere EXISTENCE changes what runs, each with a fixed content that
  does exactly what its absence does (:data:`EQUIVALENT_FILES`): ``.bash_profile`` reads
  ``.bash_login`` else ``.profile`` (bash stops at the first of the three that exists),
  ``.bash_login`` reads ``.profile``, ``.ssh/rc`` runs ``/etc/ssh/sshrc`` else sshd's own xauth step
  (sshd runs ``~/.ssh/rc`` INSTEAD of them). WHY (security finding, HIGH): an agent could create a
  missing ``~/.profile``, ``~/.bash_profile``, ``~/.ssh/rc`` or ``config.fish`` inside the sandbox,
  and it ran outside at the person's next login.

Each placeholder made is recorded (:data:`MANIFEST`) — and every folder above it this created —
so an uninstall (:func:`remove`) takes back the ones still empty and nothing else: a file the
person has since written in, or a folder they put something in, stays (KI-677).

Usage::

    made = ensure(places, home, manifest_path)     # the placeholders created now
    gone = remove(manifest_path)                   # uninstall: the still-empty ones, deepest first
"""

from __future__ import annotations

import errno
import logging
import glob
import json
import os
import stat
from pathlib import Path

from ......kernel import constants, persistence_places
from ......kernel.bounded_files import atomic_write, read_small_text
from ...places import Places
from . import session_placeholders
from . import agent_placeholders

logger = logging.getLogger(__name__)
MANIFEST = "placeholders.json"
#: The places the last start could not give a placeholder (a folder on the way is a link), for the
#: status page (:func:`unplaced`; review: a log line alone is never seen).
UNPLACED = "placeholders-unplaced.json"
#: Startup files, relative to home, whose empty form changes nothing.
#: ``.config/mimeapps.list`` too (KI-672): an empty one names no default application, and a missing
#: one could be CREATED inside to make the desktop open a file type or a link with an agent's program.
NOOP_FILES = (".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".bashrc", ".bash_logout", ".xprofile",
              ".xsessionrc", ".pam_environment", ".ssh/authorized_keys", ".ssh/authorized_keys2", ".config/mimeapps.list",
              ".profile", ".ssh/environment", ".ssh/config", ".config/fish/config.fish", *session_placeholders.NOOP,
              # Round 8 2c058e: a missing user.conf could be created with DefaultEnvironment=LD_PRELOAD=…;
              # an empty one sets nothing (its drop-in folder user.conf.d is a startup folder).
              ".config/systemd/user.conf")
#: Startup files, relative to home, whose EXISTENCE changes what runs, with the content that does what
#: their absence does (bash(1) INVOCATION; sshd(8) SSHRC). An uninstall removes one only while it still
#: holds exactly this.
EQUIVALENT_FILES = {
    ".bash_profile": "# Blackbox placeholder: does what bash does when there is no ~/.bash_profile.\n"
                     "if [ -f ~/.bash_login ] && [ -r ~/.bash_login ]; then . ~/.bash_login; elif [ -f ~/.profile ] && [ -r ~/.profile ]; then . ~/.profile; fi\n",
    ".bash_login": "# Blackbox placeholder: does what bash does when there is no ~/.bash_login.\n"
                   "if [ -f ~/.profile ] && [ -r ~/.profile ]; then . ~/.profile; fi\n",
    ".ssh/rc": "# Blackbox placeholder: does what sshd does when there is no ~/.ssh/rc.\n"
               "if [ -r /etc/ssh/sshrc ]; then exec /bin/sh /etc/ssh/sshrc; fi\n"
               "if read proto cookie && [ -n \"$DISPLAY\" ]; then\n"
               "  case $DISPLAY in localhost:*) d=\"unix:${DISPLAY#localhost:}\";; *) d=$DISPLAY;; esac\n"
               "  printf 'remove %s\\nadd %s %s %s\\n' \"$d\" \"$d\" \"$proto\" \"$cookie\" | xauth -q -\n"
               "fi\n",
    **session_placeholders.FORMS,   # the desktop session's start files (round 8 2c058e)
}
#: Closed files, relative to home, that get NO placeholder, each with its reason: the window managers'
#: configs (:data:`session_placeholders.NO_SAFE_FORM`) and the tool start files. WHY none for a tool:
#: an empty one is not its absence — ~/.vimrc stops Vim loading defaults.vim, ~/.emacs hides
#: ~/.emacs.d/init.el, ~/.tmux.conf hides ~/.config/tmux/tmux.conf, ~/.irbrc hides
#: ~/.config/irb/irbrc, ~/.inputrc hides /etc/inputrc. While missing such a file stays creatable inside
#: the sandbox; the hooks refuse an agent's write to it (kernel ``tool_start``, the shell-startup
#: permission).
TOOL_START_REASON = ("an empty one changes the tool: it hides another config the tool reads instead "
                     "(~/.emacs hides ~/.emacs.d/init.el, ~/.tmux.conf the XDG one, ~/.vimrc defaults.vim)")
#: Why a build tool's settings file gets none (DOM-006 N11; :func:`_no_form`).
BUILD_SETTINGS_REASON = ("an empty one changes the build: ~/.cargo/config shadows ~/.cargo/config.toml, and a placeholder makes "
                         "~/.cargo or ~/.gradle on a machine with neither tool; the hooks refuse an agent's write")
#: OrbStack's and Colima's ssh files; one the person's settings include does get a placeholder (:func:`every`).
SSH_TOOL_REASON = "a placeholder makes the tool's folder on a machine without it, and ssh reads the file only once it is included"
NO_PLACEHOLDER: dict[str, str] = {**session_placeholders.NO_SAFE_FORM,
                                  **{name: TOOL_START_REASON for name in persistence_places.tool_start.FILES},
                                  **{place.removeprefix("{home}/"): BUILD_SETTINGS_REASON
                                     for place in persistence_places.package_settings.BUILD_SETTINGS},
                                  **{place.removeprefix("{home}/"): SSH_TOOL_REASON for place in persistence_places.ssh_files.FILES}}
MAX_MANIFEST_BYTES = 256 * 1024
#: ``agent_placeholders.forms(home)``: each closed agent and Hermes file's placeholder, by path.
Forms = dict[str, agent_placeholders.Placeholder]


def _inside(path: str, home: str) -> bool:
    return path.startswith(home.rstrip("/") + "/")


def wanted(places: Places, home: str) -> tuple[list[str], list[str]]:
    """``(folders, files)`` placeholders *places* needs in *home* (missing ones only)."""
    folders, files = every(places, home)
    return [path for path in folders if not os.path.lexists(path)], [path for path in files if not os.path.lexists(path)]


def every(places: Places, home: str) -> tuple[list[str], list[str]]:
    """``(folders, files)``: every placeholder *places* can need in *home*, there or not. The
    launcher is handed them all and makes the missing ones at EVERY agent start
    (BB-LINUX-PENDING-7649fb: one the person deleted after this sync was creatable by the next
    agent); :func:`form` gives each file's contents and mode."""
    # Never an editor's or tool's folder (N7.20): an empty ~/.vim or ~/.emacs.d changes which config the tool reads.
    twins = _canonical_twins((*places.startup_folders, *places.startup_files, *places.no_write_files))
    folders = [path for path in (*places.startup_folders, *_hermes_plugin_folders()) if _inside(path, home) and path not in twins
               and not persistence_places.tool_start.is_start(path) and persistence_places.editors.present(path, home)
               and path not in _no_form(home)]
    noop = {os.path.join(home.rstrip("/"), name) for name in (*NOOP_FILES, *EQUIVALENT_FILES)} | _refused_settings_files(home)
    # Every closed agent hook file and Hermes settings file too, in its "no hooks" form (security finding, HIGH: :mod:`.agent_placeholders`).
    noop |= {*agent_placeholders.wanted(home), *persistence_places.ssh_files.included(home).files}   # a missing ssh include: empty sets nothing
    files = [path for path in (*places.startup_files, *places.no_write_files) if path in noop and path not in twins
             and persistence_places.editors.present(path, home)]
    files += persistence_places.editors.existing_profile_files(home, places.startup_globs)   # what a profile lacks, too
    return list(dict.fromkeys(folders)), list(dict.fromkeys(files))


def _canonical_twins(paths: tuple[str, ...]) -> set[str]:
    """The resolved forms of the places whose written form goes through a link: never a placeholder.

    WHY (BB-LINUX-PENDING-53154b, the Linux tester's live rounds 9 and 10): ``places.build`` lists each
    startup place twice, as written and as its realpath, so the sandbox closes the real folder too.
    With ``~/.config`` a link, the realpath of ``~/.config/autostart`` is a real folder in the link's
    target, and the launcher's no-link walk (which refuses the written form at the link) made 13
    placeholder folders there. A placeholder belongs only where the person's tools look without a
    link on the way; the written form crossing the link is refused by the walk, and its twin is
    skipped here."""
    twins = set()
    for path in paths:
        real = os.path.realpath(path)
        if real != path:
            twins.add(real)
    return twins


def form(path: str, home: str, known: Forms | None = None) -> tuple[str, int]:
    """``(contents, mode)`` of the placeholder file at *path*. A caller that asks for many files reads
    ``agent_placeholders.forms(home)`` once and passes it as *known* (it reads the disk); None: read here."""
    known = agent_placeholders.forms(home) if known is None else known
    return _content(path, home, known), _mode(path, home, known)


def _hermes_plugin_folders() -> list[str]:
    """Hermes' plugin folders (``persistence_places.hermes_plugins``, the ONE list): the root's, the
    profile in use's, and each EXISTING profile's (``<root>/profiles/<name>/plugins``). WHY made when
    missing (security finding, HIGH): Hermes imports plugin code from them outside any sandbox, and a
    missing one could be created from inside it; an empty plugins folder loads nothing."""
    root = str(constants.hermes_root())
    profiles = [os.path.join(folder, "plugins") for folder in glob.glob(os.path.join(glob.escape(root), "profiles", "*"))
                if os.path.isdir(folder) and not os.path.islink(folder)]
    # <root>/profiles itself (BB-LINUX-077): the sandbox closes it to new entries, so it must exist.
    return list(dict.fromkeys([*persistence_places.hermes_plugins.folders(), *profiles, profiles_folder()]))


def profiles_folder() -> str:
    """Hermes' ``<root>/profiles``."""
    return os.path.join(str(constants.hermes_root()), "profiles")


def existing_profiles() -> list[str]:
    """Each profile folder there now (a real folder, never a link)."""
    root = profiles_folder()
    return sorted(path for path in glob.glob(os.path.join(glob.escape(root), "*")) if os.path.isdir(path) and not os.path.islink(path))


def _refused_settings_files(home: str) -> set[str]:
    """The person's run-later settings files DEC-080 refuses, from the ONE table (LES-137). Every
    group decided REFUSE there must be a file whose empty form sets nothing."""
    return {place.replace("{home}", home.rstrip("/")) for setting in persistence_places.RUN_LATER_SETTINGS
            if setting.choice == persistence_places.REFUSE and (not setting.systems or persistence_places.LINUX in setting.systems)
            for place in setting.places
            if place.startswith("{home}/") and "*" not in place} - _no_form(home)


def _no_form(home: str) -> set[str]:
    """Closed places with no safe empty form, which get no placeholder (DOM-006 N11). WHY: an empty
    ``~/.cargo/config`` SHADOWS the person's ``~/.cargo/config.toml`` (cargo reads the legacy name
    first), and a placeholder would make ``~/.cargo`` or ``~/.gradle`` on a machine with neither tool.
    While missing they stay creatable inside the sandbox; the hooks refuse an agent's write there."""
    settings = persistence_places.package_settings
    return {place.replace("{home}", home.rstrip("/")) for place in (*settings.BUILD_SETTINGS, settings.BUILD_FOLDER)}


def recorded(manifest: Path) -> list[str]:
    """The placeholders Blackbox made so far."""
    try:
        rows = json.loads(read_small_text(str(manifest), MAX_MANIFEST_BYTES) or "[]")
    except ValueError:
        return []
    return [row for row in rows if isinstance(row, str)] if isinstance(rows, list) else []


def ensure(places: Places, home: str, manifest: Path) -> list[str]:
    """Creates the placeholders *places* needs and records them in *manifest*; answers the new ones.
    Fail-open: one that can not be made is skipped (the hooks and the watch still cover it)."""
    folders, files = wanted(places, home)
    made: list[str] = []
    could_not_place: list[str] = []
    for folder in folders:
        try:
            os.close(_open_folder(folder, home, made))
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                could_not_place.append(folder)
            continue
    known = agent_placeholders.forms(home) if files else {}
    for path in files:
        try:
            text, mode = form(path, home, known)
            _write_new(path, home, text, mode, made)
            made.append(path)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):   # a folder on the way is a link: never followed
                could_not_place.append(path)
            continue
    if could_not_place:
        logger.warning("could not place %d sandbox placeholder(s): a folder on the way is a link (%s); the hooks still refuse "
                       "the writes there", len(could_not_place), ", ".join(could_not_place[:5]))
    if made:
        atomic_write(manifest, json.dumps(list(dict.fromkeys(recorded(manifest) + made))), mode=0o644)
    if could_not_place != unplaced(manifest.parent):   # written only when it changed (sync writes only what changed)
        atomic_write(manifest.parent / UNPLACED, json.dumps(could_not_place), mode=0o644)
    return made


def unplaced(state: Path) -> list[str]:
    """The places the last :func:`ensure` in *state* could not give a placeholder ([] when none)."""
    return recorded(state / UNPLACED)


#: A placeholder's mode, whatever the umask: ssh(1) refuses a group-writable ~/.ssh/config, and under
#: Fedora's and RHEL's umask 002 a plain create came out 0664 (review).
SSH_MODE = 0o600
FILE_MODE = 0o644


def _mode(path: str, home: str, known: Forms) -> int:
    form = known.get(path)
    if form and form.mode is not None:
        return form.mode
    session = next((mode for name, mode in session_placeholders.MODES.items() if path == os.path.join(home.rstrip("/"), name)), None)
    if session is not None:
        return session
    return SSH_MODE if path.startswith(os.path.join(home.rstrip("/"), ".ssh") + "/") else FILE_MODE


def _write_new(path: str, home: str, text: str, mode: int, made: list[str]) -> None:
    """Creates *path* (never through a link, in a folder reached with no link followed below
    *home*, never over anything there) holding *text* with exactly *mode*: the umask is overridden
    by fchmod. Folders made on the way are appended to *made*."""
    folder = _open_folder(os.path.dirname(path), home, made)
    name = os.path.basename(path)
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=folder)
        try:
            os.fchmod(fd, mode)
            data = text.encode("utf-8")
            if os.write(fd, data) != len(data):
                raise OSError(f"{path}: a short write")
        except BaseException:
            # WHY (review): an empty or cut .bash_profile left by a full disk would stop bash reading
            # .profile, unrecorded. The file this call just made is taken back.
            os.unlink(name, dir_fd=folder)
            raise
        finally:
            os.close(fd)
    finally:
        os.close(folder)


#: A folder opened with no link followed (G21.2).
_FOLDER_NO_LINK = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_folder(folder: str, home: str, made: list[str] | None) -> int:
    """A descriptor of *folder* under *home*: *home* opened as the system names it (a home may sit
    behind a system link), then each part below it with ``O_NOFOLLOW`` (G21.2, CWE-59: a
    ``~/.config`` made a link had placeholders written, and taken back, in the folder it points to).
    A missing part is made (mode 0700) and appended to *made* when *made* is given; with None a
    missing part raises. A part that is a link raises (never followed: BB-LINUX-080) and the caller
    skips that placeholder, saying it could not be placed."""
    base = home.rstrip("/")
    parts = [] if folder.rstrip("/") == base else os.path.relpath(folder, base).split("/")
    if (not _inside(folder, home) and parts) or ".." in parts:
        raise OSError(f"{folder} is not under {home}")
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    here = base
    try:
        for part in parts:
            here = f"{here}/{part}"
            if made is not None and not _exists_at(part, fd):
                os.mkdir(part, 0o700, dir_fd=fd)
                made.append(here)
            # A link below the home is never followed (BB-LINUX-080, High): an agent runs as the
            # person, so "a folder the person owns" is any folder it chose; one sandbox start wrote
            # 14 placeholders through a linked ~/.config. The placeholder is skipped and said.
            child = os.open(part, _FOLDER_NO_LINK, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        # WHY: the dashboard is long-running: a refused link must not leak the held folder.
        os.close(fd)
        raise
    return fd


def _exists_at(name: str, folder: int) -> bool:
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _content(path: str, home: str, known: Forms) -> str:
    """What the placeholder at *path* holds: an agent's or Hermes' "no hooks" form, "" for a no-op
    one, else its :data:`EQUIVALENT_FILES` text."""
    form = known.get(path)
    if form:
        return form.text
    return next((text for name, text in EQUIVALENT_FILES.items() if path == os.path.join(home.rstrip("/"), name)), "")


def _still_ours(path: str, size: int, name: str, folder: int, home: str) -> bool:
    """*path* (a regular file of *size* bytes, the entry *name* of the held *folder*) still holds
    exactly what Blackbox wrote."""
    if size == 0:
        return True
    texts = [text for each, text in EQUIVALENT_FILES.items() if path.endswith("/" + each)]
    form = agent_placeholders.forms(home).get(path)
    texts += [form.text] if form and form.text else []
    if not texts or size > max(len(text.encode()) for text in texts):
        return False
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=folder)
    try:
        return os.read(fd, size + 1).decode("utf-8", "replace") in texts
    finally:
        os.close(fd)


def remove(manifest: Path, home: str | None = None) -> list[str]:
    """Takes back every placeholder *manifest* recorded that is still what Blackbox made — an empty
    regular file or one holding exactly its :data:`EQUIVALENT_FILES` text, an empty folder (deepest first, so a folder emptied by the step before goes too) —
    then the manifest; answers what went. Never follows a link, never removes anything with
    content, and never anything reached through a link below *home* (the person's, by default):
    the folder of each is opened as :func:`_open_folder` opens it (G21.2). Fail-open: one that can
    not be removed is left."""
    home = home or str(Path.home())
    gone = []
    for path in sorted(recorded(manifest), key=lambda each: each.count("/"), reverse=True):
        try:
            folder = _open_folder(os.path.dirname(path), home, None)
        except OSError:
            continue
        try:
            if _take_back(os.path.basename(path), folder, path, home):
                gone.append(path)
        except OSError:
            continue
        finally:
            os.close(folder)
    manifest.unlink(missing_ok=True)
    return gone


def _take_back(name: str, folder: int, path: str, home: str) -> bool:
    """Removes the entry *name* of the held *folder* if it is still what Blackbox made."""
    facts = os.stat(name, dir_fd=folder, follow_symlinks=False)
    if stat.S_ISREG(facts.st_mode) and _still_ours(path, facts.st_size, name, folder, home):
        os.unlink(name, dir_fd=folder)
    elif stat.S_ISDIR(facts.st_mode) and _is_empty(name, folder):
        os.rmdir(name, dir_fd=folder)
    else:
        return False
    return True


def _is_empty(name: str, folder: int) -> bool:
    fd = os.open(name, _FOLDER_NO_LINK, dir_fd=folder)
    try:
        return not os.listdir(fd)
    finally:
        os.close(fd)


__all__ = ["EQUIVALENT_FILES", "MANIFEST", "NOOP_FILES", "NO_PLACEHOLDER", "ensure", "every", "form", "recorded", "remove", "wanted"]
