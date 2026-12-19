"""The person's moved config and data folders (audit #1, XDG Base Directory spec): systemd's user
units, environment.d, user tmpfiles, autostart, D-Bus services and the rest live under
``$XDG_CONFIG_HOME`` (default ``~/.config``) and ``$XDG_DATA_HOME`` (default ``~/.local/share``).
The persistence lists name the defaults; :func:`moved` adds each place again under a moved folder,
so both spellings are refused, closed and watched.

The values are read from this process's environment AND from environment.d itself (round 8
e095d3): the policy is rendered by whichever process asks — the dashboard, a Hermes session started
from a terminal — and one that never inherited the user manager's environment closed only the
defaults, so a folder moved there stayed open. environment.d is worked out as systemd does
(environment.d(5); review of 25c09587bb): the system's folders and the person's, a same-named file
in a higher folder hiding a lower one, files in name order, each line using what earlier lines and
the manager's base variables (HOME, USER, LOGNAME, XDG_RUNTIME_DIR) set — ``$A``, ``${A}``,
``${A:-default}``, ``${A:+alternate}`` — exactly as the root helper's reader does
(``helper/src/platform/linux/enforce/environment_d.rs``; ONE shared test vector,
``helper/tests/environment_d_vectors.json``). A value using a variable this can not know is
could-not-tell: it is reported (:func:`could_not_tell`, a WARNING) and never skipped, and the folder
it names with unknown variables taken as empty — what systemd does — is closed as well. A value that
is empty, relative or the default itself adds nothing (the spec: a relative value is invalid and
ignored; systemd does not expand ``~``).

Usage::

    folders = moved(LINUX_PERSISTENCE_FOLDERS)     # each "{home}/.config/…" also under $XDG_CONFIG_HOME
"""

from __future__ import annotations

import glob
import logging
import os
import re

from ..bounded_files import read_small_text

logger = logging.getLogger(__name__)

#: The default folder, as the lists spell it, and the variable that moves it.
DEFAULTS = (("{home}/.config", "XDG_CONFIG_HOME"), ("{home}/.local/share", "XDG_DATA_HOME"))
#: Where environment.d is read from (environment.d(5)), lowest priority first; the person's is highest.
SYSTEM_ENVIRONMENT_D = ("/usr/lib/environment.d", "/usr/local/lib/environment.d", "/run/environment.d", "/etc/environment.d")
OWN_ENVIRONMENT_D = "{home}/.config/environment.d"
#: The most environment.d files read, and the most bytes of each.
MAX_FILES, MAX_FILE_BYTES = 256, 64 * 1024
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def expand(value: str, known: dict[str, str], unknown_as_empty: bool = False) -> str | None:
    """*value* as environment.d works it out from *known*: outer quotes removed, ``$A``, ``${A}``,
    ``${A:-d}``, ``${A:+a}``. None when a variable is not in *known* (unless *unknown_as_empty*, as
    systemd itself reads it) or the value uses quoting this does not work out."""
    for quote in ('"', "'"):
        if len(value) >= 2 and value.startswith(quote) and value.endswith(quote):
            value = value[1:-1]
            break
    if any(mark in value for mark in "\"'\\`"):
        return None
    out, rest = [], value
    while "$" in rest:
        at = rest.index("$")
        out.append(rest[:at])
        rest = rest[at + 1:]
        if rest.startswith("{"):
            end = rest.find("}")
            if end < 0:
                return None
            body, rest = rest[1:end], rest[end + 1:]
            part = _braced(body, known, unknown_as_empty)
            if part is None:
                return None
            out.append(part)
            continue
        name = _NAME.match(rest)
        if not name:
            out.append("$")
            continue
        if name.group(0) not in known and not unknown_as_empty:
            return None
        out.append(known.get(name.group(0), ""))
        rest = rest[name.end():]
    out.append(rest)
    return "".join(out)


def _braced(body: str, known: dict[str, str], unknown_as_empty: bool) -> str | None:
    for marker in (":-", ":+"):
        if marker in body:
            key, other = body.split(marker, 1)
            if key not in known and not unknown_as_empty:
                return None
            value = known.get(key, "")
            if marker == ":-":
                return value if value else expand(other, known, unknown_as_empty)
            return expand(other, known, unknown_as_empty) if value else ""
    if body not in known and not unknown_as_empty:
        return None
    return known.get(body, "")


def _files(home: str) -> list[str]:
    """environment.d's files for the person at *home*, in the order systemd reads them."""
    by_name: dict[str, str] = {}
    for folder in (*SYSTEM_ENVIRONMENT_D, OWN_ENVIRONMENT_D.replace("{home}", home)):
        for path in sorted(glob.glob(os.path.join(folder, "*.conf")))[:MAX_FILES]:
            by_name[os.path.basename(path)] = path   # a higher folder hides the same name
    return [by_name[name] for name in sorted(by_name)]


def environment_d(home: str, base: dict[str, str]) -> dict[str, tuple[str | None, str | None]]:
    """Every key environment.d sets for the person at *home*: (its value worked out or None, its value
    with unknown variables taken as empty or None), from the manager's *base* variables on."""
    known, out = dict(base), {}
    for path in _files(home):
        for line in (read_small_text(path, MAX_FILE_BYTES) or "").splitlines():
            line = line.strip()
            if line.startswith("#") or "=" not in line:
                continue
            key, value = (part.strip() for part in line.split("=", 1))
            worked, empty = expand(value, known), expand(value, known, unknown_as_empty=True)
            out[key] = (worked, empty)
            if worked is None:
                known.pop(key, None)
            else:
                known[key] = worked
    return out


def _base(home: str) -> dict[str, str]:
    """The user manager's base variables for the person at *home* (this process's user)."""
    name = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    uid = os.getuid() if hasattr(os, "getuid") else 0   # windows-footgun: ok — environment.d is Linux's; Windows reads nothing here
    return {"HOME": home, "USER": name, "LOGNAME": name, "XDG_RUNTIME_DIR": f"/run/user/{uid}"}


def could_not_tell(home: str | None = None) -> list[tuple[str, str]]:
    """``(variable, why)`` for each moved home environment.d sets with a variable this can not know."""
    home = home or os.path.normpath(os.path.expanduser("~"))
    found = environment_d(home, _base(home))
    return [(variable, "uses a variable environment.d does not set") for _default, variable in DEFAULTS
            if variable in found and found[variable][0] is None]


def moved(paths: tuple[str, ...], environ: dict[str, str] | None = None) -> tuple[str, ...]:
    """*paths* and, for each under a default folder that the environment or environment.d moves,
    the same place under the moved folder (absolute, normalised); order kept, no repeats. A given
    *environ* (tests) is read alone."""
    home = os.path.normpath(os.path.expanduser("~"))
    out = list(paths)
    for default, variable in DEFAULTS:
        values = [(os.environ if environ is None else environ).get(variable, "")]
        if environ is None:
            found = environment_d(home, _base(home)).get(variable)
            if found is not None:
                worked, empty = found
                if worked is None:
                    logger.warning("blackbox: $%s in environment.d uses a variable Blackbox can not know: could not tell "
                                   "where it points; the folder it names with that variable empty is closed", variable)
                values += [value for value in (worked, empty) if value]
        for value in values:
            if not value.startswith("/"):
                continue
            target = os.path.normpath(value)
            if target in (default.replace("{home}", home), "/"):
                continue
            out += [target + path[len(default):] for path in paths if path == default or path.startswith(default + "/")]
    return tuple(dict.fromkeys(out))


__all__ = ["DEFAULTS", "MAX_FILES", "MAX_FILE_BYTES", "OWN_ENVIRONMENT_D", "SYSTEM_ENVIRONMENT_D", "could_not_tell",
           "environment_d", "expand", "moved"]
