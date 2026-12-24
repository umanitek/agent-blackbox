"""Browser profile roots that appear while their browser is not installed, reported (Linux).

The sandbox closes every EXISTING profile root to writes (``kernel.protected_defaults.
BROWSER_PROFILE_PLACES``, the never-list's ``ro`` lines), but a root missing when an agent starts can
not be bound, and a placeholder would create ``~/.mozilla`` or ``~/.config/google-chrome`` on a machine
without the browser. So each sandbox sync looks instead (:func:`check`, called by ``prepare``): a root
that appears after the first look while no matching browser is installed was prepared BEFORE the
browser existed — an agent planting a profile (with its extension) for the person's first run, which
the dashboard's pairing would then trust. One HIGH finding per root. A root made while its browser is
installed by root in the system's own program folders (``kernel.root_owned``: a distribution package,
a system snap, a system Flatpak known by its app id) raises none; a browser in the person's own folders
(``~/.local/bin``, a ``flatpak --user`` install) does not count, since an agent can put one there. The
first look only records what is there.

Usage::

    browser_roots.check(home, state)   # at each sync; findings through the audit log
"""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from ......kernel import protected_defaults
from ......kernel.bounded_files import atomic_write, read_small_text
from ......kernel.root_owned import held_by_root

#: The finding a root made without its browser raises.
FINDING_ID = "agent:browser-profile-prepared"
#: Where the roots already seen are kept (in the sandbox's state folder).
SEEN_FILE = "browser-roots-seen.json"
#: Which programs make each root (a root's folder name after the home → the browser's program names);
#: a Flatpak root is matched by its app id first (:data:`_FLATPAK_APP`).
_PROGRAMS = (
    ("/.mozilla/", ("firefox", "firefox-esr")), ("/snap/firefox/", ("firefox",)),
    ("google-chrome", ("google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable")),
    ("chromium", ("chromium", "chromium-browser")),
    ("Brave-Browser", ("brave-browser", "brave")), ("microsoft-edge", ("microsoft-edge", "microsoft-edge-stable")),
    ("vivaldi", ("vivaldi", "vivaldi-stable")), ("opera", ("opera",)),
)
#: The system's own program folders: an installed browser is a root-owned program here (the
#: distribution's package, a system snap or Flatpak). WHY never the person's PATH (review FIX FIRST on
#: 70c13e9215): a one-line ~/.local/bin/firefox made any new ~/.mozilla/firefox look like the
#: browser's own first run.
SYSTEM_PROGRAM_FOLDERS = ("/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/snap/bin", "/var/lib/flatpak/exports/bin")


#: A Flatpak profile root: ``~/.var/app/<app id>/``. Flatpak exports the browser under that app id
#: (``/var/lib/flatpak/exports/bin/org.mozilla.firefox``), never as ``firefox`` (review FIX FIRST on 1bd6c1b26f).
_FLATPAK_APP = re.compile(r"/\.var/app/([A-Za-z0-9_.-]+)/")


def _programs(root: str) -> tuple[str, ...]:
    flatpak = _FLATPAK_APP.search(root)
    if flatpak:
        return (flatpak.group(1),)
    for marker, programs in _PROGRAMS:
        if marker in root:
            return programs
    return ()


def _installed(programs: tuple[str, ...], folders: tuple[str, ...] = SYSTEM_PROGRAM_FOLDERS) -> bool:
    """Whether any of *programs* is installed: an executable of that name in one of *folders* (the
    system's own), held by root all the way up (``kernel.root_owned.held_by_root``, the opener's rule)."""
    for program in programs:
        found = shutil.which(program, path=os.pathsep.join(folders))
        if found and held_by_root(found):
            return True
    return False


def _roots(home: str) -> list[str]:
    return [home.rstrip("/") + root[1:] for root in protected_defaults.BROWSER_PROFILE_ROOTS
            if root.startswith("~/") and not root.startswith("~/Library/")]


def check(home: str, state: Path) -> list[str]:
    """Records the roots there now; reports each one new since the last look whose browser is not
    installed (the first look reports nothing). Answers the roots reported."""
    seen_file = state / SEEN_FILE
    first = not seen_file.exists()
    try:
        seen = set(json.loads(read_small_text(str(seen_file), 64 * 1024) or "[]"))
    except ValueError:
        seen = set()
    present = [root for root in _roots(home) if os.path.isdir(root)]
    new = [root for root in present if root not in seen]
    reported = [] if first else [root for root in new if not _installed(_programs(root))]
    if reported:
        _report(home, reported)
    if new or first:
        state.mkdir(parents=True, exist_ok=True)
        atomic_write(seen_file, json.dumps(sorted(seen | set(present))), mode=0o600)
    return reported


def _report(home: str, roots: list[str]) -> None:
    from ...... import audit   # late: only a new root asks
    shown = ", ".join(root.replace(home.rstrip("/"), "~", 1) for root in roots)
    audit.record_for("agent-sandbox", event="browser_profile_prepared", findings=[{
        "identifier": FINDING_ID, "category": "escalation", "severity": "high", "source": "custom", "kind": "flag-only",
        "title": "A browser profile folder appeared before that browser was installed",
        "matched": "browser-profile-prepared", "confirmed": False, "evidence": shown[:300],
        "advice": ("A browser keeps its sign-ins and extensions in this folder, and the browser is not installed here. "
                   "Something prepared it before the browser's first run: an agent could plant an extension that way. "
                   "Look at what is in it, and remove it if you did not make it.")}],
        detail={"decision": "flag", "roots": len(roots)})


__all__ = ["FINDING_ID", "SEEN_FILE", "check"]
