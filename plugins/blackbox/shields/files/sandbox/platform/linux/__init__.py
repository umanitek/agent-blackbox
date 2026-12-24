"""Layer 2 on Linux: the agent sandbox is ``blackbox-sandbox`` (the helper crate's second program,
installed root-owned with the system protection helper), started by the same POSIX launchers as on
macOS with the line-oriented policy this package renders (design "Linux deep layers" §1).

What it refuses, and how (the launcher's own doc, ``helper/src/platform/linux/sandbox/mod.rs``):
protected items under mode-0000 masks, Blackbox's own places and the startup places read-only,
the folders above an item pinned — in a private user + mount namespace locked by a nested one;
no new privileges; seccomp (terminal injection, the kernel keyrings, bpf, perf, userfaultfd);
Landlock's signal and abstract-socket scopes on kernel 6.12+; the session bus hidden (so the
keyring is out of reach, F4); local ports, ssh back into this machine and Docker's TCP port refused
per agent by the root helper, matching the agent's cgroup scope.

What it can not do, said plainly (§1.4): no unprivileged user namespaces (a hardened kernel, a
container; Ubuntu 23.10+ until Blackbox's AppArmor rule is installed) → hooks only; a startup FILE
that does not exist is not closed (``.bash_profile``: hooks and the real-time watch; F1); below
6.12 an X11 display stays reachable through its abstract socket; GUI editors on X11 can read and
drive every window (F11); Electron editors run with their own sandbox off; a policy change applies
at the agent's next start.

Pattern: one **Strategy** of :mod:`..` (the platform facade).

Usage::

    unavailable()                                 # None, or why not (from the launcher's probe)
    text = render(places, "sha256:…", allowances)
    launcher_script("claude", here, profile)
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from ......kernel import constants
from ......kernel.persistence_places import startup_places
from ...places import Places
from . import browser_roots, cover_events, network, placeholders
from .apps import APPS, ELECTRON_FLAGS, open_app
from .sandboxed import process_is_sandboxed
from .network import NetworkRules
from .launchers import ONCE_MINUTES, ONCE_SUFFIX, PROJECT_INDEX, RUN_INFIX, command_shim, launcher_script, shell_shim
from .opener import FOLDER_OPENER, find_app, find_person_app, is_driver, open_folder, open_url, open_with
from . import probe
from .probe import unavailable
from .processes import SYSTEM_NAME, ProcessFacts, describe, is_system, terminate
from .profile import PROFILE_SUFFIX, SANDBOX, hides_socket, render
from .shims import BREW_PATHS, BREW_READ_ONLY, MANAGER_FOLDERS, brew_shim, broker_shims, manager_shims, open_shim, osascript_shim, spawn_brew, stop_group
from .tools import SETUID_NOTE, SETUID_TOOLS, TOOLS_FOLDER, refresh_tools


def run_script(_script: str) -> tuple[int, str]:
    raise OSError("AppleScript runs only on macOS")


def prepare(places: Places, home: str, state: Path) -> list[str]:
    """Creates the startup places' placeholders (:mod:`.placeholders`) and records them in *state*'s
    manifest; answers the ones made now."""
    made = placeholders.ensure(places, home, state / placeholders.MANIFEST)
    browser_roots.check(home, state)   # a profile root made before its browser was installed
    cover_events.collect(state)
    return made


def network_rules(text: str) -> Optional[NetworkRules]:
    """What the policy *text* refuses on the network (:func:`.network.network_rules`). Also records the
    covers the launcher reported lost: WHY here, the helper asks for these rules every few seconds
    while it runs, and nothing else of this package is called that often."""
    cover_events.collect(constants.blackbox_home() / "sandbox")
    return network.network_rules(text)


#: How many unplaced places the status row names before "and N more".
NAMED_UNPLACED = 3


def layers(state: Optional[Path] = None) -> list[dict[str, str]]:
    """Each sandbox layer, enforced here or why not (:func:`.probe.layers`), plus whether every
    missing startup place got its placeholder (review of DEC-199: one :func:`prepare` could not place
    under a linked folder and said so only in the log). *state* defaults to the sandbox's folder."""
    rows = probe.layers()
    if not rows or rows[0].get("enforced") != "yes":   # no layer holds: the files row already says why
        return rows
    home = str(Path.home())
    missed = placeholders.unplaced(state or constants.blackbox_home() / "sandbox")
    if not missed:
        return [*rows, {"layer": "startup-placeholders", "enforced": "yes",
                        "note": "every missing startup place holds an empty placeholder, so an agent can not create one"}]
    shown = ", ".join(path.replace(home, "~", 1) for path in missed[:NAMED_UNPLACED])
    more = f" and {len(missed) - NAMED_UNPLACED} more" if len(missed) > NAMED_UNPLACED else ""
    return [*rows, {"layer": "startup-placeholders", "enforced": "no",
                    "note": f"{len(missed)} missing startup place(s) got no placeholder because a folder on the way is a link "
                            f"({shown}{more}): an agent in the sandbox can create them; Blackbox's hooks still refuse that "
                            "write. Make the linked folder a real folder to close them"}]


def unprepare(state: Path) -> list[str]:
    """Uninstall: takes back the placeholders :func:`prepare` made that are still empty (KI-677)."""
    return placeholders.remove(state / placeholders.MANIFEST)


#: Whether this machine's helper reports the sandbox's refusals itself: the kernel keeps no denial log the helper reads: a refusal shows only in the tool's output (KI-693).
HELPER_REPORTS_REFUSALS = False

__all__ = [
    "APPS",
    "BREW_PATHS",
    "BREW_READ_ONLY",
    "ELECTRON_FLAGS",
    "FOLDER_OPENER",
    "HELPER_REPORTS_REFUSALS",
    "MANAGER_FOLDERS",
    "ONCE_MINUTES",
    "ONCE_SUFFIX",
    "PROFILE_SUFFIX",
    "PROJECT_INDEX",
    "RUN_INFIX",
    "SANDBOX",
    "SETUID_NOTE",
    "SETUID_TOOLS",
    "SYSTEM_NAME",
    "TOOLS_FOLDER",
    "ProcessFacts",
    "brew_shim",
    "broker_shims",
    "command_shim",
    "describe",
    "find_app",
    "find_person_app",
    "hides_socket",
    "is_driver",
    "is_system",
    "launcher_script",
    "layers",
    "manager_shims",
    "network_rules",
    "open_app",
    "open_folder",
    "open_shim",
    "open_url",
    "open_with",
    "osascript_shim",
    "prepare",
    "process_is_sandboxed",
    "refresh_tools",
    "render",
    "run_script",
    "shell_shim",
    "spawn_brew",
    "startup_places",
    "stop_group",
    "terminate",
    "unavailable",
    "unprepare",
]
