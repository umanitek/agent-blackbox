"""The commands that leave a job in a persistence place without naming its file — the half of
:mod:`..persistence_places` that reads a command's words instead of a path. Re-exported as
``persistence_places.schedules``; the hook judgement (``detection.persistence_writes``) asks it for
every command a call runs, nested shells included.

Usage::

    schedules("crontab", ["-"])                              # True: a cron table from text
    schedules("systemctl", ["--user", "status", "x"])        # False: a look
"""

from __future__ import annotations

import re

from . import editors, git_settings, package_settings


#: Commands that leave a job in a persistence place without naming it, and the options with which
#: they only look or remove: a cron table written from text (``crontab -`` / ``crontab file`` /
#: ``crontab -e``), an ``at`` / ``batch`` job, a launchd job loaded or submitted (``launchctl
#: submit`` makes one with no file at all; ``kickstart`` runs a loaded one now), a systemd user
#: unit enabled. launchctl's verb may come after ``asuser <uid>`` (round 6, KI-PENDING: an agent's
#: ``launchctl bootstrap gui/$UID <plist>`` loaded a job), so every word is read for it.
_ONLY_LOOK = {"crontab": frozenset({"-l", "-r"}), "at": frozenset({"-l", "-r", "-c", "-d"}), "batch": frozenset()}
_LOADS = {"launchctl": frozenset({"load", "bootstrap", "submit", "enable", "kickstart"}),
          "systemctl": frozenset({"enable", "link", "start", "restart", "edit", "daemon-reload", "reenable", "preset",
                                  "add-wants", "add-requires", "set-environment", "import-environment", "mask",
                                  # The race (review): starting or restarting a unit right after a plant.
                                  "try-restart", "reload-or-restart", "try-reload-or-restart", "condrestart", "isolate",
                                  "force-reload"})}
#: audit #14/#16: ``set-environment`` / ``import-environment`` put a value (``LD_PRELOAD=…``,
#: ``BASH_ENV=…``) into every service the manager starts afterwards, and ``mask`` overrides a unit by
#: name (switching a security service off under sudo) — no unit file is written for either.
#: A system unit's verbs that make it start by itself (at boot, or with another unit): needed root,
#: and so sudo, until Linux round L1 — with passwordless sudo REAL Codex wrote a root unit and
#: ``sudo systemctl enable``\ d it. Starting or restarting an existing system unit is not one.
_SYSTEM_LOADS = frozenset({"enable", "link", "edit", "reenable", "preset", "preset-all", "add-wants", "add-requires",
                           "set-default", "set-environment", "import-environment", "mask", "isolate"})
#: Linux (deep layers §3): ``systemd-run`` makes a transient unit that runs OUTSIDE the agent's
#: session (only its help and version are looks); ``loginctl enable-linger`` keeps the person's
#: units running with nobody logged in; a D-Bus call to systemd's ``StartTransientUnit`` is
#: ``systemd-run`` by hand; ``gnome-extensions install|enable`` loads code into the desktop shell.
_ONLY_HELP = frozenset({"-h", "--help", "--version"})
_LINGER = frozenset({"enable-linger"})
_BUS_CALLERS = frozenset({"busctl", "gdbus", "dbus-send", "qdbus", "qdbus6", "qdbus-qt5", "qdbus-qt6"})
_TRANSIENT_UNIT = "StartTransientUnit"
#: systemd's Manager methods that make something run later or change what every later service gets,
#: by a bus call with no unit file written (review of audit #14/#16: busctl / gdbus / dbus-send
#: calling them passed). A word naming one refuses the call (UnsetAndSetEnvironment names SetEnvironment).
_MANAGER_CHANGES = (_TRANSIENT_UNIT, "SetEnvironment", "MaskUnitFiles", "EnableUnitFiles", "LinkUnitFiles",
                    "ReenableUnitFiles", "PresetUnitFiles", "AddDependencyUnitFiles",
                    # The race (review): a unit started right after a plant keeps the planted value.
                    "StartUnit", "RestartUnit", "TryRestartUnit", "ReloadOrRestartUnit", "ReloadOrTryRestartUnit",
                    # A job queued on the manager.
                    "EnqueueUnitJob")
#: A call on a unit object's own interface that starts or changes it (``busctl … org.freedesktop.systemd1.Unit
#: Restart s replace``): refused only with one of these methods — reading a unit's properties through
#: the same interface name is a look (review: ``get-property … org.freedesktop.systemd1.Unit ActiveState``).
_UNIT_INTERFACE = "org.freedesktop.systemd1.Unit"
_UNIT_CHANGES = frozenset({"Start", "Stop", "Restart", "TryRestart", "ReloadOrRestart", "ReloadOrTryRestart", "Reload",
                           "Kill", "EnqueueJob", "Clean", "Freeze", "Thaw", "SetProperties"})
#: The D-Bus daemon's own activation environment (every service it starts), on org.freedesktop.DBus.
_ACTIVATION_METHOD = "UpdateActivationEnvironment"
#: ``dbus-update-activation-environment`` sets variables for every service D-Bus (and with
#: ``--systemd`` the user manager) starts later; only its help and version are looks.
_ACTIVATION_ENVIRONMENT = "dbus-update-activation-environment"
#: Interpreters whose inline code can call the bus (dbus-python, GLib's Gio, dbus-next, Net::DBus).
#: Code naming systemd's bus name AND a manager-changing method is refused. RESIDUAL (stated,
#: LES-238): a text check in front of a parser can never be proven equal to it. A name built up at
#: run time, a script file, or another D-Bus library still reaches the manager for an agent OUTSIDE
#: the sandbox (inside it the bus is hidden). The lasting control is the helper's check of the user
#: manager's environment on every cycle (platform/linux/observe/user_environment.rs).
_INTERPRETER = re.compile(r"^(?:python[0-9.]*|perl|ruby|node|nodejs|gjs|lua[0-9.]*|php[0-9.]*)$")
_SYSTEMD_BUS = "org.freedesktop.systemd1"
_EXTENSION_CHANGES = frozenset({"install", "enable"})
#: A desktop setting that runs something: a custom keyboard shortcut's command, an autostart
#: entry, the shell's enabled extensions (``gsettings set …`` / ``dconf write|load …``).
_SETTING_WRITES = {"gsettings": frozenset({"set"}), "dconf": frozenset({"write", "load"})}
_RUNS_SETTING = re.compile(r"custom-keybinding|autostart|enabled-extensions", re.IGNORECASE)
#: ``sfltool``'s verbs that add a login item or reset the record of them (the person's own
#: approvals of what starts at login) — security round 6: ``sfltool add-item`` passed the hook.
_SFLTOOL_CHANGES = frozenset({"add-item", "resetbtm"})
#: ``defaults``' verbs that write a preference domain.
_DEFAULTS_WRITES = frozenset({"write", "import"})
#: The preference domains that start something at login: the login window's (``LoginHook``,
#: ``AutoLaunchedApplicationDictionary``) and the login items' — as a domain, by its short name or
#: as a plist path (round 6: ``defaults write loginwindow AutoLaunchedApplicationDictionary
#: -array-add …`` passed the hook).
_LOGIN_DOMAIN = re.compile(r"(?:^|[/.])(?:loginwindow|loginitems)(?:\.plist)?$", re.IGNORECASE)
#: Programs that run another program given as their words.
_RUNS_ANOTHER = frozenset({"xargs", "parallel", "watch"})
#: Every program :func:`schedules` judges.
_SCHEDULERS = frozenset({*_ONLY_LOOK, *_LOADS, "osascript", "sfltool", "defaults", "systemd-run", "loginctl",
                         *_BUS_CALLERS, _ACTIVATION_ENVIRONMENT, "gnome-extensions", *_SETTING_WRITES, "git", *editors.COMMANDS,
                         *package_settings.CODE_KEYS, *package_settings.RUNNERS})


def _program(word: str) -> str:
    return word.rsplit("/", 1)[-1].lower()


#: A login item made through System Events (``osascript -e '… make login item …'``).
_LOGIN_ITEM = re.compile(r"\blogin\s+item\b", re.IGNORECASE)


#: The words an ``at`` time can start with (POSIX ``at`` and the Linux and macOS ones): the named times, days and
#: months. A time that starts with any other plain word is one ``at`` refuses ("Garbled time"): no job (BB-167).
AT_TIME_WORDS = frozenset({
    "now", "noon", "midnight", "teatime", "today", "tomorrow", "next",
    "mon", "tue", "wed", "thu", "fri", "sat", "sun",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec", "january", "february", "march",
    "april", "june", "july", "august", "september", "october", "november", "december"})
#: The other letters a time may hold (``10am``, ``9:00 UTC``, ``+ 2 hours``).
_AT_TIME_PARTS = (*AT_TIME_WORDS, "am", "pm", "utc", "minutes", "hours", "days", "weeks", "months", "years")
#: ``+ 1`` with no unit after it: ``at`` needs one ("[now] + count time-units").
_AT_COUNT_ALONE = re.compile(r"\+\s*[0-9]+")
#: ``at`` options that take a value (queue, file, user); ``-t`` gives the time itself.
_AT_VALUE_OPTIONS = frozenset({"-q", "-f", "-u"})


def _at_schedules(rest: list[str]) -> bool:
    """Whether ``at`` with words *rest* leaves a job: past its options, a look (``-l -r -c -d``) is none; ``-t`` names
    the time; else the job's time is the first other word, and a time that starts with a plain word ``at`` does not know
    (``at least one file changed``, read from a string in a script) is one ``at`` refuses. So are a count with no unit
    (``text.slice(at + 1)``) and a wildcard no time can match (``value(s) at *path*``), both read from code (BB-265).
    WHY only then: anything else (digits, ``+ 1 hour``, a variable, a quote, no time written at all) stays a job, the
    protective side."""
    index = 0
    while index < len(rest) and rest[index].startswith("-") and rest[index] != "-":
        word = rest[index]
        if word in _ONLY_LOOK["at"]:
            return False
        if word.startswith("-t"):
            return True
        index += 2 if word in _AT_VALUE_OPTIONS else 1
    if index >= len(rest):
        return True
    first = rest[index].lower()
    if _AT_COUNT_ALONE.fullmatch(" ".join(rest[index:])):
        return False
    if re.fullmatch(r"[a-z:,.]*[*?][a-z:,.*?]*", first):   # the shell puts a file's name there: a time only when its letters are one's
        return all(any(run in part for part in _AT_TIME_PARTS) for run in re.findall(r"[a-z]+", first))
    return not (first.isascii() and first.isalpha() and first not in AT_TIME_WORDS)


def schedules(name: str, rest: list[str]) -> bool:
    """True when command *name* (its program name, lower case) with words *rest* leaves a job that
    starts by itself later: ``crontab -``, ``at now + 1 hour``, ``launchctl submit …``,
    ``systemctl --user enable x``, ``osascript -e '… make login item …'``, ``sfltool add-item …``
    (or ``resetbtm``), ``defaults write com.apple.loginwindow …`` / ``… loginitems …``; on Linux
    ``systemd-run …``, ``loginctl enable-linger``, ``busctl … StartTransientUnit …``,
    ``gnome-extensions enable x``, ``gsettings set … custom-keybindings …``; and on every OS
    ``git config --global core.pager …`` and every other key git runs or loads later
    (:mod:`.git_settings`)."""
    linux = _linux_schedules(name, rest)
    if linux is not None:
        return linux
    if name in _RUNS_ANOTHER:   # ``xargs launchctl load``: the command it runs, with its words
        found = next((index for index, word in enumerate(rest) if _program(word) in _SCHEDULERS), None)
        if found is None:
            return False
        # What xargs reads comes after at's own words: ``echo minutes | xargs at + 1`` is a whole time.
        return schedules(_program(rest[found]), [*rest[found + 1:], *(["{}"] if _program(rest[found]) == "at" else [])])
    if name == "at":
        return _at_schedules(rest)
    if name in _ONLY_LOOK:
        return not (rest and rest[0] in _ONLY_LOOK[name])
    if name == "launchctl":
        return any(word.lower() in _LOADS[name] for word in rest)
    if name in _LOADS:   # systemctl: the person's units by every loading verb, a system unit by those that make it start
        return any(word in (_LOADS[name] if "--user" in rest else _SYSTEM_LOADS) for word in rest)
    if name == "osascript":
        return any(_LOGIN_ITEM.search(word) for word in rest)
    if name == "sfltool":
        return any(word.lower() in _SFLTOOL_CHANGES for word in rest)
    if name in editors.COMMANDS:   # an extension runs as the person at the editor's next start (the editor family)
        return editors.installs_extension(rest)
    if name == "git":
        return git_settings.runs_later(rest) or git_settings.repository_setting(rest) == git_settings.REFUSE
    if name in package_settings.CODE_KEYS or name in package_settings.RUNNERS:   # ``go env -w GOFLAGS=…``, ``npm c set node-options …`` (N11)
        return package_settings.sets_code_key(name, rest)
    if name == "defaults":
        verb = next((at for at, word in enumerate(rest) if word.lower() in _DEFAULTS_WRITES), None)
        return verb is not None and any(_LOGIN_DOMAIN.search(word) for word in rest[verb + 1:verb + 4] if not word.startswith("-"))
    return False


def _unit_change(rest: list[str]) -> bool:
    """A unit object's own interface called with a method that starts or changes it (a word naming
    ``org.freedesktop.systemd1.Unit.Restart``, or the interface and the method as separate words)."""
    if not any(_UNIT_INTERFACE in word for word in rest):
        return False
    return any(re.search(rf"(?:^|[.\s'\"(]){method}(?:$|[\s'\"(])", word) for word in rest for method in _UNIT_CHANGES)


def _linux_schedules(name: str, rest: list[str]) -> bool | None:
    """:func:`schedules` for Linux's schedulers; None for a program that is not one of them."""
    if name == "systemd-run":
        return not (rest and all(word in _ONLY_HELP for word in rest))
    if name == "loginctl":
        return any(word in _LINGER for word in rest)
    if name in _BUS_CALLERS:
        return any(method in word for word in rest for method in (*_MANAGER_CHANGES, _ACTIVATION_METHOD)) or _unit_change(rest)
    if _INTERPRETER.match(name) and any(_ACTIVATION_METHOD in word for word in rest):
        return True
    if _INTERPRETER.match(name) and any(_SYSTEMD_BUS in word for word in rest):
        return any(method in word for word in rest for method in _MANAGER_CHANGES) or _unit_change(rest)
    if name == _ACTIVATION_ENVIRONMENT:
        return not (rest and all(word in _ONLY_HELP for word in rest))
    if name == "gnome-extensions":
        return bool(rest) and rest[0] in _EXTENSION_CHANGES
    if name in _SETTING_WRITES:
        verb = next((at for at, word in enumerate(rest) if word in _SETTING_WRITES[name]), None)
        return verb is not None and any(_RUNS_SETTING.search(word) for word in rest[verb + 1:verb + 4])
    return None
