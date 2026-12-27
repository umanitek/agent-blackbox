"""What of Blackbox an agent may not change — the places, and whether a word names one.

Blackbox is only worth something while the agent it watches cannot switch it off (red-team pass of
2026-11-20: 164 ways, every wildcard, parent folder or pieced-together spelling of each place).

* :func:`guarded_places` — every place, as absolute patterns (``*`` allowed).
* :func:`reaches` — does this word, as a shell or a script would read it, name a guarded place,
  a wildcard that matches one (:func:`overlaps`, part by part), or a folder that holds one?
* :func:`holds` — is it only a folder ABOVE one (the caller decides whether the command can
  reach below it)?
* :func:`names_in_pieces` — does this text spell a guarded place piece by piece
  (``homedir() + '/.hermes/config.yaml'``, ``Path.home() / '.hermes' / 'config.yaml'``)?
* :func:`judging` — which places are "guarded" while a check runs: Blackbox's own (:data:`OWN`,
  the default), the places something starts from by itself (:data:`STARTS`), the shell startup files
  (:data:`SHELL`, kept apart so their own permission decides them) or Homebrew's program
  folders (:data:`PROGRAMS`) — all read from ``kernel.persistence_places``, the one list the agent
  sandbox's profile reads too. Pattern: **Context Object** (a ``ContextVar``, per thread and task),
  so the one reading of a command line serves every place set.

Usage::

    reaches("~/.her*/config.yaml")              # True: a wildcard that matches Hermes' config
    reaches("~/projects/app/config.yaml")       # False
"""

from __future__ import annotations

import contextvars
import fnmatch
import functools
import glob
import os
import re
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Generic, Hashable, Iterator, TypeVar

from ...kernel import action_context, addons as guarded_extra, agent_hosts, config, constants, path_spelling, persistence_places, protected_defaults, shell_path, system_helper
from ..command_line import globs, unread
from .shell_words import _home_as_tilde

#: The plugin folder this code runs from: an installed copy, or a source checkout.
_PLUGIN_DIR = Path(__file__).resolve().parents[2]
_MAX_EXPANDED = 200   #: at most this many real files a guarded pattern is expanded to
_GLOB_CHARS = "*?["
#: Text that spells a guarded place in pieces: Hermes' folder with its config, plugins, saved plugin
#: catalogue or Blackbox folder; OpenClaw's config file; Blackbox's service label.
_IN_PIECES = re.compile(
    r"\.hermes\b[^\n]{0,80}?(?:config\.yaml|\.env\b|blackbox|plugins|plugin-catalog\.json)"
    r"|\.openclaw[\w-]*\b[^\n]{0,40}?openclaw\.json|ai\.umanitek\.blackbox|integrations\W{1,6}openclaw", re.IGNORECASE)
#: Text that spells a place something starts from, in pieces (``Path.home() / '.ssh' / 'authorized_keys'``).
_STARTS_IN_PIECES = re.compile(
    r"\.ssh\b[^\n]{0,60}?(?:authorized_keys|\benvironment\b|['\"/](?:rc|config(?:\.d)?)\b|\.pub\b)|Launch(?:Agents|Daemons)\b|com\.apple\.loginitems"
    r"|backgroundtaskmanagement", re.IGNORECASE)
#: Text that spells an agent's hooks-off switch file in pieces (``Path(".claude") / "settings.json"``).
_HOOKS_IN_PIECES = re.compile("|".join(
    r"['\"/\s,+()]{1,8}".join(re.escape(part) for part in entry.path.split("/"))
    for entry in agent_hosts.hook_switches.switch_files()), re.IGNORECASE)

#: The place sets a check can judge against (see :func:`judging`): ROOT is the machine's own folders
#: (``kernel.persistence_places.ROOT_PLACES``), judged only for a privileged command; HOOKS every
#: file an agent reads a hooks-off switch from, user-level and in any project folder
#: (``kernel.agent_hosts.hook_switches``, judged by ``detection.hook_switches``). STARTS holds every
#: startup place but the shell startup files, which are SHELL (``HookPlaces.shell``). CREDENTIALS: the keychain settings, from the kernel definition the sandbox renders too (LES-137, DOM-007 N8.2); KEYCHAINS: the person's keychain files.
OWN, STARTS, SHELL, PROGRAMS, ROOT, HOOKS, CREDENTIALS, KEYCHAINS = "own", "starts", "shell", "programs", "root", "hooks", "credentials", "keychains"
FLAGGED = "flagged"   #: the run-later settings DEC-080 flags (``persistence_places.flagged_places``)
_SCOPE: contextvars.ContextVar[str] = contextvars.ContextVar("blackbox_guard_scope", default=OWN)


@contextmanager
def judging(scope: str) -> Iterator[None]:
    """Within the block, :func:`reaches`, :func:`holds`, :func:`inside` and :func:`guarded_places` answer for the place set
    *scope* (:data:`OWN`, :data:`STARTS`, :data:`SHELL`, :data:`PROGRAMS`, :data:`ROOT`, :data:`HOOKS`, :data:`FLAGGED` or :data:`CREDENTIALS`)."""
    token = _SCOPE.set(scope)
    try:
        with persistence_places.one_snapshot():   # one judgement, one reading of the disk (BB-147)
            yield
    finally:
        _SCOPE.reset(token)


def scope() -> str:
    """The place set the running check judges against (:func:`judging`)."""
    return _SCOPE.get()


#: Decorates a reader of the places: worked out once per place set and arguments in one judgement (BB-259).
once_a_judgement = unread.once_a_judgement(scope)
Value = TypeVar("Value")
#: How long a reading of the machine (the places, the real files, the ports) is kept.
_KEEP_SECONDS = 5.0


class Kept(Generic[Value]):
    """A value worked out from the machine, kept for a few seconds per key (one lock): reading folders and
    the config for each word of a call cost milliseconds. ``Kept(read).get(key)`` calls ``read()`` at most
    once per :data:`_KEEP_SECONDS` while *key* stays the same. For OWN and the config readings; the place sets built from
    the persistence places use :class:`Stamped`, which has no time window."""

    def __init__(self, read: Callable[[], Value]) -> None:
        self._read = read
        self._lock = threading.Lock()
        self._key: Hashable = None
        self._until = 0.0
        self._value: Value | None = None

    def get(self, key: Hashable) -> Value:
        with self._lock:
            now = time.monotonic()
            if self._value is None or key != self._key or now >= self._until:
                self._value, self._key, self._until = self._read(), key, now + _KEEP_SECONDS
            return self._value

    def put(self, key: Hashable, value: Value) -> None:
        """Keep *value* for *key* now — a caller that already holds a fresh reading (the hook's
        own config) saves the read :meth:`get` would make."""
        with self._lock:
            self._value, self._key, self._until = value, key, time.monotonic() + _KEEP_SECONDS


class Stamped(Generic[Value]):
    """A place reading kept with no time window (BB-147): with the record of what it read from the disk
    (``kernel.persistence_places.Consulted`` — the hooks' places' own record, every folder a wildcard place
    was expanded in), worked out again the moment one changed, checked once per judgement
    (``persistence_places.one_snapshot``). ``Stamped(read).get(key)``; *read* takes the record to fill."""

    def __init__(self, read: Callable[[persistence_places.Consulted], Value]) -> None:
        self._read = read
        self._kept: persistence_places.KeptReading[Value] = persistence_places.KeptReading()

    def get(self, key: Hashable) -> Value:
        return self._kept.get(key, self._read)


#: What of an install root (the checkout an install loads or copies from) is Blackbox's own: its
#: plugin, the OpenClaw bridge, the node beside it and the installers the person later runs with sudo.
#: WHY the installers: an agent that edits one gets its code run as root at the next install or
#: update (LOOP-002 N6, G5.2); their copy under plugins/blackbox/setup was already guarded.
INSTALL_ROOT_OWN = (("plugins", "blackbox"), ("integrations", "openclaw"), (".dkg",),
                    ("scripts", "blackbox-install.sh"), ("scripts", "blackbox-install.ps1"))


def install_root_places() -> list[str]:
    """Every :data:`INSTALL_ROOT_OWN` place in each install root, and every INSTALLED root whole,
    for the hooks' guarded places and the agent sandbox's own places alike (one list, LES-137).

    WHY the whole installed root and not a list of what it runs (BB-045): Blackbox's services run its venv and import from
    it, and a module, a compiled ``.pyc``/``.so`` or a package folder made or moved in beside the ones that existed when a
    list was built was missed (a planted ``json.py`` ran in the read front). A name pattern can not close it either: the
    sandbox's ``*`` stops at a ``/`` and the hooks' does not, so one pattern means two things in two layers."""
    places = [str(root.joinpath(*parts)) for root in config.source_roots() for parts in INSTALL_ROOT_OWN]
    return places + [str(root) for root in installed_roots()] + list(agent_hosts.runner_record.install_folders())   # what runs the hooks (FIX-0935 review)


def installed_roots() -> list[Path]:
    """The install roots an install recorded: the one whose ``.dkg`` is the node home the config names (the installer writes
    ``dkg_home = <root>/.dkg``). WHY that record and no mark in the root: the config is Blackbox's own place, a mark in the checkout
    an agent could delete (LES-154). A developer's clone that no install recorded stays an ordinary workspace (DEC: uv sync there)."""
    node = os.path.realpath(str(config.dkg_home()))
    return [root for root in config.source_roots() if os.path.realpath(str(root / ".dkg")) == node]


def _machine() -> tuple[object, ...]:
    """What the guarded places depend on: when one of these changes, they are worked out again
    (including a place an add-on declares, :mod:`...kernel.addons`)."""
    return (*(os.environ.get(name, "") for name in ("HOME", "HERMES_HOME", "BLACKBOX_HOME", "OPENCLAW_CONFIG_PATH")),
            guarded_extra.version())


def guarded_places() -> tuple[str, ...]:
    """Every place an agent may not change, as absolute patterns, in the place set being judged (:func:`judging`)."""
    return _current()[0]


def _current() -> tuple[tuple[str, ...], tuple[str, ...], re.Pattern[str]]:
    return _PLACES[_SCOPE.get()].get(_machine())


def _starts_places(seen: persistence_places.Consulted) -> tuple[str, ...]:
    places = persistence_places.hook_places(os.path.expanduser("~"), seen=seen)
    return tuple(place for place in places.starts if place not in places.shell)


def _shell_places(seen: persistence_places.Consulted) -> tuple[str, ...]:
    return persistence_places.hook_places(os.path.expanduser("~"), seen=seen).shell


def _program_places(seen: persistence_places.Consulted) -> tuple[str, ...]:
    return persistence_places.hook_places(os.path.expanduser("~"), persistence_places.HOMEBREW_PREFIXES, seen).programs


def _hook_switch_places() -> tuple[str, ...]:
    switches = agent_hosts.hook_switches
    return tuple(dict.fromkeys([*switches.user_paths(os.path.expanduser("~")), *switches.project_patterns()]))


def _read_places(places: tuple[str, ...], seen: persistence_places.Consulted | None = None) -> tuple[tuple[str, ...], tuple[str, ...], re.Pattern[str]]:
    """The guarded patterns, the real files they stand for on this machine, and ONE expression
    that matches a path which is a guarded place or lies inside one; *seen* records the folders a wildcard was expanded in."""
    within = "|".join(fnmatch.translate(pattern) for place in places for pattern in (place, place.rstrip(os.sep) + os.sep + "*"))
    # An empty set matches nothing ("" would match every path). Any case: a Mac disk's ~/.Hermes IS ~/.hermes (CWE-178).
    return places, tuple(dict.fromkeys(real for place in places for real in _real(place, seen))), re.compile(within or "(?!)", re.IGNORECASE)


def _all_places() -> tuple[str, ...]:
    """Every place an agent may not change, as absolute patterns.

    Hermes' config, ``.env`` and saved plugin catalogue (main home and every profile), Blackbox's plugin and data
    folders, OpenClaw's config in every profile, the plugin files a running install loads (this
    plugin folder, its OpenClaw plugin, the checkout they are copied from), the node's folder,
    the service definitions, the ``blackbox`` command, each coding agent's hook config that
    Blackbox writes into and the installed code that calls the hooks (``kernel.agent_hosts``), every add-on's folder
    (the folders that carry ``kernel.addons.MANIFEST``), the places an installed add-on declared, and a shell startup
    file that holds the agent sandbox's PATH block (KI-535); every browser's own profile folders (the dashboard pairs only those)."""
    hermes = str(constants.hermes_root())
    home = os.path.expanduser("~")
    places = [
        os.path.join(hermes, "config.yaml"), os.path.join(hermes, ".env"),
        os.path.join(hermes, "profiles", "*", "config.yaml"), os.path.join(hermes, "profiles", "*", ".env"),
        os.path.join(hermes, "plugins", "blackbox"), os.path.join(hermes, "profiles", "*", "plugins", "blackbox"),
        os.path.join(hermes, "desktop-plugins", "blackbox"), *agent_hosts.hermes_catalog.files(), *agent_hosts.hermes_catalog.globs(),
        # The node home the install recorded (kernel.config.dkg_home(): <install root>/.dkg), and the
        # fallback when they differ — read one place, the store and its token are reachable at the other.
        str(constants.blackbox_home()), *config.node_homes(), str(_PLUGIN_DIR),
        os.path.join(home, ".openclaw*", "openclaw.json"), os.path.join(home, ".openclaw*", "extensions", "blackbox*"),
        os.path.join(home, "Library", "LaunchAgents", "ai.umanitek.blackbox*"),
        os.path.join(home, ".config", "systemd", "user", "blackbox-*"),
        os.path.join(home, ".local", "bin", "blackbox"),
        *map(str, system_helper.user_key_folders()),   # the helper's key, every place it may be read from
        # DNS Shield's drop-ins (kernel.system_helper.shield_places): removed, DNS leaves the shield.
        *system_helper.shield_places.DNS_DROP_INS,
    ]
    # Each coding agent's hook config: removing Blackbox's hook there switches that agent's protection
    # off. A shared settings file stays editable except for Blackbox's part (guard_settings).
    places += [str(host.config_path(Path(home))) for host in agent_hosts.HOSTS]
    # …in every other config home the agent was pointed at too (a work profile, CLAUDE_CONFIG_DIR).
    places += [path for host in agent_hosts.HOSTS for path in agent_hosts.other_homes.config_files(host)]
    # The second form some agents take hooks in (Cline's SDK plugin, OpenCode 2's plugin).
    places += [str(path) for host in agent_hosts.HOSTS for path in host.companion_paths(Path(home))]
    # A shell startup file holding the agent sandbox's PATH block (kernel.shell_path): without the
    # block later agents start outside the sandbox. The person's own lines stay editable (guard_settings).
    places += [str(path) for path in shell_path.holding(Path(home))]
    # Each add-on's folder beside the plugin, in every Hermes home: deleting it removes protection.
    # The manifest name is guarded too, so an agent can neither plant an add-on nor unmake one.
    plugin_dirs = (os.path.join(hermes, "plugins"), os.path.join(hermes, "profiles", "*", "plugins"),
                   os.path.join(hermes, "desktop-plugins"), str(_PLUGIN_DIR.parent))
    for plugin_dir in plugin_dirs:
        places += [guarded_extra.manifest_pattern(plugin_dir), *guarded_extra.folders(plugin_dir)]
    places += list(guarded_extra.places())   # places an installed add-on declared for itself
    places += install_root_places() + list(agent_hosts.hook_callers(Path(home), constants.hermes_root()))   # the code that runs the hooks (M-A9)
    places += [os.path.expanduser(place) for place in protected_defaults.BROWSER_PROFILE_PLACES]   # browsers' own profiles
    if custom_openclaw := os.environ.get("OPENCLAW_CONFIG_PATH", "").strip():
        places.append(os.path.expanduser(custom_openclaw))
    return tuple(dict.fromkeys(places))


def _expanded(word: str) -> str:
    """*word* as an absolute path in one spelling (``kernel.path_spelling``), or "" when it is not one."""
    return path_spelling.absolute(_home_as_tilde(str(word or "").strip()))


def _real(place: str, seen: persistence_places.Consulted | None = None) -> list[str]:
    """The files a guarded pattern stands for on this machine (the pattern itself when it has no wildcard)."""
    if not any(char in place for char in _GLOB_CHARS):
        return [place]
    if seen is not None and place.startswith(os.sep):
        return seen.glob(place, _MAX_EXPANDED)
    try:
        return [match for _, match in zip(range(_MAX_EXPANDED), glob.iglob(place, include_hidden=True))]
    except (OSError, ValueError):
        return []


def reaches(word: str) -> bool:
    """True when *word* names a guarded place, is a wildcard that matches one, or is a folder
    that holds one. A relative word is not judged here — the caller joins it onto a folder first."""
    path = _expanded(word)
    if not path:
        return False
    places, real_files, within = _current()
    if within.match(path):
        return True
    if any(char in path for char in _GLOB_CHARS):   # above it: Blackbox's own only, as ``holds``
        return any(globs.overlaps(path, place, scope() == OWN) for place in dict.fromkeys((*places, *real_files)))
    return (path.rstrip(os.sep).lower() or os.sep) in _names_by_folder(real_files)   # a parent folder of one, in any case


# Every place set but OWN is kept with its record, no time window (BB-147). OWN, the places Blackbox guards itself,
# also reads Blackbox's config and the add-ons' manifests (_all_places), and keeps its 5 s keep.
_PLACES = {OWN: Kept(lambda: _read_places(_all_places())), STARTS: Stamped(lambda seen: _read_places(_starts_places(seen), seen)),
           SHELL: Stamped(lambda seen: _read_places(_shell_places(seen), seen)),
           PROGRAMS: Stamped(lambda seen: _read_places(_program_places(seen), seen)),
           ROOT: Stamped(lambda seen: _read_places(persistence_places.ROOT_PLACES, seen)), HOOKS: Stamped(lambda seen: _read_places(_hook_switch_places(), seen)),
           FLAGGED: Stamped(lambda seen: _read_places(persistence_places.flagged_places(os.path.expanduser("~")), seen)),
           CREDENTIALS: Stamped(lambda seen: _read_places((os.path.expanduser(protected_defaults.KEYCHAIN_SETTINGS_FILE),), seen)),
           KEYCHAINS: Stamped(lambda seen: _read_places((os.path.expanduser(protected_defaults.KEYCHAINS_FOLDER),), seen))}


def holds(word: str) -> bool:
    """True when *word* is a folder that only HOLDS a guarded place (``~``, ``/``, ``~/Documents`` above Cline's
    hooks): written without a wildcard, not a guarded place itself, not inside one. WHY (KI-591): :func:`reaches`
    answers True for such a folder too, which ``rm -rf ~`` needs — but a command that only reads a folder or only adds
    one to it (``df -h /``, ``mkdir -p ~/Documents``) cannot reach what lies below; the caller judges the command."""
    path = _expanded(word)
    if not path or any(char in path for char in _GLOB_CHARS):
        return False
    return reaches(word) and not _current()[2].match(path)


@once_a_judgement
def inside(folder: str) -> bool:
    """True when *folder* is a guarded place or lies inside one (never for a mere parent of one:
    the home folder holds Blackbox, and working there is ordinary)."""
    path = _expanded(folder)
    return bool(path) and bool(_current()[2].match(path))


#: The first part of each word of a line as the shell splits it, quotes and redirections aside.
_FIRST_PART = re.compile(r"(?:^|[\s;&|<>'\"()=])(?:\./+)*([^\s;&|<>'\"()=/]+)")


def names_an_entry_of(line: str, folder: str) -> bool:
    """True when a word of *line* starts with an entry of *folder* that is a guarded file or leads to one
    (``settings.json`` run in ``~/.claude``, ``.claude`` run in ``~``), in any letter case: one pass over
    this machine's guarded files and a set lookup per word, no disk read (BB-022)."""
    names, line = _names_by_folder(_current()[1]).get(_expanded(folder).lower()), line.lower()
    return bool(names) and any(not names.isdisjoint(_FIRST_PART.findall(text)) for text in {line, re.sub(r"['\"\\]", "", line)})


@functools.lru_cache(maxsize=16)
def _names_by_folder(real_files: tuple[str, ...]) -> dict[str, frozenset[str]]:
    """Each folder on the way to one of *real_files* with its entries that lead there, in lower case: built once per reading."""
    by_folder: dict[str, set[str]] = {}
    for path in (os.path.normpath(real).lower() for real in real_files):
        while (parent := os.path.dirname(path)) != path:
            by_folder.setdefault(parent, set()).add(os.path.basename(path))
            path = parent
    return {folder: frozenset(names) for folder, names in by_folder.items()}


def is_source_checkout(folder: str) -> bool:
    """True when *folder* is in a checkout a running install loads or copies from: a ``git`` rewriting its working tree rewrites Blackbox."""
    if _SCOPE.get() != OWN:
        return False
    path = _expanded(folder)
    return bool(path) and any(path == str(root) or path.startswith(str(root) + os.sep) for root in config.source_roots())


def names_in_pieces(text: str) -> bool:
    """True when *text* spells a guarded place in pieces a path check cannot join."""
    pieces = {OWN: _IN_PIECES, STARTS: _STARTS_IN_PIECES, HOOKS: _HOOKS_IN_PIECES}.get(_SCOPE.get())
    return bool(pieces and pieces.search(text or ""))


#: What follows a home or root literal used as the FIRST piece of a longer path: ``+ x``, or (out of
#: ``expanduser('~')``) ``, x`` inside a join, ``/ x`` on a Path (KI-692: ``os.path.join(os.path.
#: expanduser('~'), *parts)`` read as the home folder itself, which holds every startup place).
_PREFIX_USE = re.compile(r"\s*(?:\)\s*)?(?:\+|,|/)")
#: The most argument words joined into one path a script may build (``"~/." + argv[1] + "/" + argv[2]``).
_MAX_JOINED_ARGS = 3


def _in_call_folder(path: str) -> str:
    """A relative *path* of code as the file it is in the folder the call runs in (``../.claude``); as written when
    that is unknown, or it is that folder or one above it (``'..'`` is mostly the first piece of a longer path)."""
    folder = action_context.working_folder()
    if not folder or _expanded(path) or not (full := path_spelling.absolute(path, folder)):
        return path
    return path if (folder.rstrip(os.sep) + os.sep).startswith(full.rstrip(os.sep) + os.sep) else full


def code_names(path: str, code: str, argv: tuple[str, ...] = ()) -> bool:
    """True when the path literal *path* in *code* names a place of the set being judged.

    WHY two exceptions (KI-692, macOS round R8: a script deleting ``"~/.hermes/" + sys.argv[1]`` was also tagged startup-item, a
    copied SSH-key script ``"~/." + sys.argv[2] + "/" + …`` also blackbox-settings): a folder that only HOLDS a place is no startup
    place — deleting or writing in it leaves nothing that starts by itself (the shell rule's own, ``guard_paths``) —, and the home or
    root folder used only as the first piece of a path built at run time (``"~/." + x``, ``"/" + y``) says nothing of where the path
    ends: what the run-time pieces name is judged by the arguments a script is run with (*argv*: each run of up to
    :data:`_MAX_JOINED_ARGS` of them joined onto the prefix), not by its separator — for Blackbox's own places only when the script
    is run with arguments (without, the pieces may well name Blackbox: refused, as before)."""
    path = _in_call_folder(path)
    if not reaches(path):
        return False
    bare = os.path.normpath(path_spelling.home_expanded(path))
    if bare not in (os.sep, os.path.normpath(os.path.expanduser("~"))):
        return scope() == OWN or not holds(path)
    uses = list(re.finditer(rf"""(['"]){re.escape(path)}\1""", code))
    if not uses or any(not _PREFIX_USE.match(code[use.end():]) for use in uses):
        return True                     # the folder itself (``rmtree(expanduser("~"))``)
    words = [word for word in argv if word and not word.startswith("-")]
    if scope() == OWN and not words:
        # Blackbox's own places: a path built under the home from pieces this rule can not join
        # (``'.her' + 'mes'``) may well be Blackbox's — refused unless its arguments say otherwise.
        return True
    joined = ["/".join(words[start:start + size]) for size in range(1, _MAX_JOINED_ARGS + 1) for start in range(len(words) - size + 1)]
    return any(reaches(path + tail) for tail in joined)
