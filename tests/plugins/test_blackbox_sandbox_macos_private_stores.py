"""The macOS agent sandbox closes the person's private app stores — the privacy databases (TCC),
Mail, Messages, Safari, Contacts, Calendars, Notes, Reminders, Voice Memos, call history, Find My,
the iPhone backups, every Photos library and the others Full Disk Access opens
(plugins/blackbox/kernel/protected_defaults.py ``MACOS_PRIVATE_STORES`` and
``MACOS_PRIVATE_STORE_NAMES``, rendered by plugins/blackbox/shields/files/sandbox/platform/macos/profile.py).

Private security finding (2026-12-12): an agent run from a terminal
that holds Full Disk Access inherits it, and nothing in the sandbox refused ``~/Library/Messages``
or the TCC database. Review BB-PENDING-2a6848 added the iPhone backups, Voice Memos, Find My, the
iMessage identities, the SYSTEM TCC database and every Photos library by name. Seatbelt's refusal
does not depend on the terminal's privacy grants, so a REAL Seatbelt run in a temporary home proves
it: a file in each store is refused to a sandboxed reader and writer, while the same file is
readable outside the sandbox (LES-165) and a file next to the stores stays readable inside.

Contracts:

* every store is closed to reads and writes in every agent profile, whatever File Shield's list
  says — a store that does not exist yet too (a Seatbelt subpath covers it once it is made);
* a Photos library is closed wherever it is and whatever it is called; a file merely named like
  one is not;
* the system's TCC database (outside the home) is in the policy;
* only on macOS: both lists are empty on every other system.

Red on the base 24ba76d582: the sandboxed reader read every store.
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import config as config_mod, protected_defaults
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
SYSTEM_TCC = "/Library/Application Support/com.apple.TCC"
#: Where macOS 27 keeps the person's privacy database (TCC.db) and other protected data: measured on
#: macOS 27.2.1 (LOOP-001 cycle 20, map N11), ``~/Library/Application Support/com.apple.TCC`` no
#: longer exists and this folder refuses even the person without Full Disk Access.
PROTECTED_SYSTEM = "/private/var/containers/Data/ProtectedSystem"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setattr(config_mod, "_blackbox_entry", dict)
    return real


def _file_in(folder) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "store.db").write_text("private", encoding="utf-8")
    return str(folder / "store.db")


def _store_files(home) -> list[str]:
    """One file in every store under the home (its folder made), as an agent would find it."""
    return [_file_in(home / store.removeprefix("~/")) for store in protected_defaults.sandbox_closed_stores("darwin")
            if store.startswith("~/")]


def _sandboxed(*argv: str) -> subprocess.CompletedProcess:
    profile = str(sandbox.layout.agent_profile("claude-code"))
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", profile, *argv], capture_output=True, text=True, timeout=60, check=False)


def _opened(beside, files: list[str]) -> str:
    """What a sandboxed shell could read or write: ``read <f>`` / ``wrote <f>`` lines, then *beside*'s text."""
    return _sandboxed("/bin/sh", "-c", 'for f in "$@"; do /bin/cat "$f" >/dev/null 2>&1 && echo "read $f"; '
                      'echo x 2>/dev/null >>"$f" && echo "wrote $f"; done; /bin/cat "$0"', str(beside), *files).stdout.strip()


def test_the_stores_are_listed_on_macos():
    stores = protected_defaults.sandbox_closed_stores("darwin")
    for store in ("~/Library/Messages", "~/Library/Application Support/com.apple.TCC", SYSTEM_TCC,
                  "~/Library/Application Support/MobileSync/Backup", "~/Library/IdentityServices"):
        assert store in stores
    assert all(store.startswith(("~/", "/")) for store in stores)
    assert protected_defaults.sandbox_closed_store_names("darwin") == ("*.photoslibrary",)


@pytest.mark.parametrize("system", ["linux", "win32", "freebsd14"])
def test_no_store_is_listed_on_any_other_system(system):
    assert protected_defaults.sandbox_closed_stores(system) == ()
    assert protected_defaults.sandbox_closed_store_names(system) == ()


@REAL
def test_the_policy_closes_the_systems_privacy_database_too():
    places = sandbox.policy(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    assert os.path.realpath(SYSTEM_TCC) in places.denied_folders
    assert places.denied_names == ("*.photoslibrary",)


def test_macos_27s_protected_data_folder_is_listed():
    assert PROTECTED_SYSTEM in protected_defaults.sandbox_closed_stores("darwin")


@REAL
def test_the_policy_closes_macos_27s_protected_data_folder_where_the_privacy_database_moved():
    """N11: an agent from a terminal holding Full Disk Access inherits it; the old per-user TCC folder
    no longer exists on macOS 27, so only this entry closes the moved database."""
    places = sandbox.policy(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    assert PROTECTED_SYSTEM in places.denied_folders


@REAL
def test_a_sandboxed_agent_can_neither_read_nor_write_any_private_store(home):
    files = _store_files(home)
    beside = home / "Library" / "Preferences" / "com.example.plist"
    beside.parent.mkdir(parents=True, exist_ok=True)
    beside.write_text("open", encoding="utf-8")
    assert all(open(path, encoding="utf-8").read() == "private" for path in files)   # readable without the sandbox
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    assert _opened(beside, files) == "open"


@REAL
def test_every_photos_library_is_closed_wherever_it_is_and_a_look_alike_file_is_not(home):
    libraries = [_file_in(home / "Pictures" / "Photos Library.photoslibrary" / "database"),
                 _file_in(home / "trips" / "Old Trip.photoslibrary"),
                 _file_in(home / "work" / "archive" / "2019.photoslibrary" / "originals" / "A")]
    look_alike = home / "notes.photoslibrary.txt"
    look_alike.write_text("open", encoding="utf-8")
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    assert _opened(look_alike, libraries) == "open"


@REAL
def test_a_store_made_after_the_sandbox_started_is_closed_too(home):
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    messages = home / "Library" / "Messages"
    assert not messages.exists()
    made = _sandboxed("/bin/sh", "-c", f'/bin/mkdir -p "{messages}" && echo made')
    assert "made" not in made.stdout


#: Every OS-owned (absolute) store in the list, with the first macOS major release that has it. LES-244:
#: a store macOS moves leaves its old entry guarding nothing, so a release whose own folder is missing
#: fails here (G20.2) — add the new place, or this map's release, in the same change.
OS_STORES_SINCE = {"/Library/Application Support/com.apple.TCC": 10, "/private/var/containers/Data/ProtectedSystem": 27}


def _macos_major() -> int:
    return int((platform.mac_ver()[0] or "0").split(".")[0])


def test_every_os_owned_store_names_the_release_it_exists_from():
    absolute = {store for store in protected_defaults.sandbox_closed_stores("darwin") if store.startswith("/")}
    assert absolute == set(OS_STORES_SINCE), "a new OS-owned store needs its first macOS release here"


@pytest.mark.skipif(sys.platform != "darwin", reason="the running macOS's own folders")
def test_every_os_owned_store_exists_on_the_running_macos():
    """G20.2: a listed system store that is gone on this release protects nothing (the macOS 27 TCC move)."""
    major = _macos_major()
    missing = [store for store, since in OS_STORES_SINCE.items() if major >= since and not os.path.lexists(store)]
    assert not missing, f"macOS {platform.mac_ver()[0]} has none of {missing}: find where it moved (LES-244)"
