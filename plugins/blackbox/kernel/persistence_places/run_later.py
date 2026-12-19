"""The settings files the person's tools run code from later, and what DEC-080 decided for each group.

One list (:data:`RUN_LATER_SETTINGS`), read by every layer through ``kernel.persistence_places``: a REFUSE group is a
startup place (the agent sandbox closes it, the hooks refuse an agent's write, the ``startup-items`` permission
relaxes it); a FLAG group raises a flag-only finding (``detection.persistence_writes``).

Usage::

    from plugins.blackbox.kernel.persistence_places import RUN_LATER_SETTINGS, REFUSE
    [place for setting in RUN_LATER_SETTINGS if setting.choice == REFUSE for place in setting.places]
"""

from __future__ import annotations

from dataclasses import dataclass

from . import editors, package_settings

#: What DEC-080 decided for a group of :data:`RUN_LATER_SETTINGS`.
REFUSE, FLAG = "refuse", "flag"


@dataclass(frozen=True)
class RunLaterSetting:
    """Settings files the person's tools run code from later: *words*, *places* (``{home}``, ``*``), *choice*, and
    the *systems* (``sys.platform`` prefixes) whose lists carry them — () for every OS."""
    words: str
    places: tuple[str, ...]
    choice: str
    systems: tuple[str, ...] = ()


_USER_SITES = ("{home}/.local/lib/python3*/site-packages", "{home}/Library/Python/*/lib/python/site-packages")
#: BB-LINUX-051, DEC-080 — the ONE place the refuse-or-flag choice for these files lives. git runs
#: what its settings name (``core.pager``, ``core.sshCommand``, ``core.fsmonitor``, ``core.hooksPath``,
#: an ``!cmd`` alias, ``include.path``) at the person's next git; Python runs a ``.pth`` file's
#: ``import`` line and ``usercustomize`` / ``sitecustomize`` at every start. REFUSE makes a group a
#: startup place (every layer closes it; the ``startup-items`` permission relaxes it); FLAG raises a
#: flag-only finding (``detection.persistence_writes``). WHY Python's are flagged: ``pip install
#: --user`` writes ``.pth`` files as everyday work.
#: Claude's desktop app runs every MCP server its config names (a command, as the person, outside every sandbox);
#: the editor family (:mod:`.editors`, ONE list) runs what its settings, tasks and MCP files name at its next start.
#: Per OS: each OS's sandbox list holds only its own places; Linux makes an EMPTY placeholder for a missing refused
#: file only for an editor on the machine (``editors.present``). Claude's desktop app has no Linux build.
MACOS, LINUX = "darwin", "linux"
RUN_LATER_SETTINGS = (
    RunLaterSetting("git's settings", ("{home}/.gitconfig", "{home}/.config/git/config"), REFUSE),
    RunLaterSetting("Claude's desktop app's MCP servers", ("{home}/Library/Application Support/Claude/claude_desktop_config.json",),
                    REFUSE, (MACOS,)),
    RunLaterSetting("an editor's settings", (*editors.files("macos"), *editors.profile_globs("macos")), REFUSE, (MACOS,)),
    RunLaterSetting("an editor's settings", (*editors.files("linux"), *editors.profile_globs("linux")), REFUSE, (LINUX,)),
    RunLaterSetting("an editor's MCP servers", editors.mcp_files(), REFUSE),
    # Build tools' and package managers' (N11): :mod:`.package_settings`.
    RunLaterSetting("a build tool's settings", package_settings.REFUSED_SETTINGS, REFUSE),
    RunLaterSetting("a build tool's settings", package_settings.MACOS_BUILD_SETTINGS, REFUSE, (MACOS,)),
    RunLaterSetting("a package manager's settings", package_settings.PACKAGE_SETTINGS, FLAG),
    RunLaterSetting("a Python startup file", tuple(f"{site}/{name}" for site in _USER_SITES
                                                   for name in ("*.pth", "usercustomize.py", "sitecustomize.py")), FLAG),
)


def decided(choice: str, globbed: bool, system: str = "") -> tuple[str, ...]:
    """The places of the groups decided *choice* (wildcards or not, *globbed*): every OS's groups, or with
    *system* only the groups of that OS."""
    return tuple(place for setting in RUN_LATER_SETTINGS if setting.choice == choice
                 and (system in setting.systems if system else not setting.systems)
                 for place in setting.places if ("*" in place) is globbed)


__all__ = ["FLAG", "LINUX", "MACOS", "REFUSE", "RUN_LATER_SETTINGS", "RunLaterSetting", "decided"]
