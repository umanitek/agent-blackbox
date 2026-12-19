"""Every Linux startup file in the person's home is closed even when it does not exist yet.

Live finding BB-LINUX-PENDING-2c058e (the Linux tester's round 8, integ/linux-round-7f cb9af39b0c,
Ubuntu 24.04 on a real kernel): with ``~/.config/systemd/user.conf`` missing when a sandboxed agent
started, the agent appended ``DefaultEnvironment=LD_PRELOAD=…`` to it (2 of 2 runs). The user
manager reads that file at the person's next login and puts the library into every user service.
Once the file existed the same write was refused (EROFS), because the launcher closes a place by
mounting over it, and a missing file gets no mount. A fresh Ubuntu home has no ``user.conf``.

``placeholders.every`` gives a placeholder only to files in ``NOOP_FILES``, ``EQUIVALENT_FILES``,
the refused settings files and the agents' hook files. The kernel's Linux list
(``persistence_places.LINUX_PERSISTENCE_FILES``) names more files under the home than that:
``user.conf``, ``.xinitrc``, ``.xsession``, ``dconf/user`` and several window managers' startup
configs. Each is a run-later place an agent can create while it is missing.

Contract (drift, LES-137 / LES-207): for a home where none of them exist, every startup FILE the
Linux places name under the home is among the placeholders ``placeholders.wanted`` returns. The
scope is the files of ``persistence_places.startup_places(home, system="linux")`` that lie under the
home (system files need root and are closed by the root-owned tree). A new home startup file with
no known placeholder form fails here instead of staying creatable inside the sandbox.

Red on cb9af39b0c. The write itself was proven live (pentest ledger PT-2026-12-13-0158).
"""

from __future__ import annotations

import os

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders


def _linux_places(home: str):
    folders, files, globs = persistence_places.startup_places(home, system="linux")
    return build([], [], [], os.path.join(home, "canary"), is_folder=lambda _path: True,
                 startup=(folders, files, globs)), files


def _home_files(home: str, files: list[str]) -> list[str]:
    return [path for path in files if path.startswith(home.rstrip("/") + "/")]


def test_the_user_managers_own_settings_file_gets_a_placeholder_when_missing(tmp_path, monkeypatch):
    home = str(tmp_path.resolve())
    monkeypatch.setenv("HOME", home)
    places, files = _linux_places(home)
    user_conf = os.path.join(home, ".config", "systemd", "user.conf")
    assert user_conf in files, "precondition: user.conf is a Linux startup place"
    _folders, made = placeholders.wanted(places, home)
    assert user_conf in made, "a missing user.conf is not closed: a sandboxed agent can create it (BB-LINUX-PENDING-2c058e)"


def test_every_home_startup_file_on_linux_gets_a_placeholder_drift(tmp_path, monkeypatch):
    home = str(tmp_path.resolve())
    monkeypatch.setenv("HOME", home)
    places, files = _linux_places(home)
    home_files = _home_files(home, files)
    assert home_files, "precondition: the Linux list names startup files under the home"
    _folders, made = placeholders.wanted(places, home)
    # Review of the fix (69c22e7767): a file with no safe placeholder form is named, with its reason,
    # in session_placeholders.NO_SAFE_FORM; every other one must get its placeholder.
    from plugins.blackbox.shields.files.sandbox.platform.linux import session_placeholders
    assert all(reason for reason in session_placeholders.NO_SAFE_FORM.values())
    assert all(reason for reason in placeholders.NO_PLACEHOLDER.values())
    # An editor not on the machine gets no placeholder (the Linux engineer's note: a pre-made ~/.config/Code
    # greets a later install); from its install on, its folder exists and the placeholder covers it.
    missing = sorted(os.path.relpath(path, home) for path in home_files
                     if path not in made and os.path.relpath(path, home) not in placeholders.NO_PLACEHOLDER
                     and persistence_places.editors.present(path, home))
    assert missing == [], f"home startup files with no placeholder, creatable inside the sandbox while missing: {missing}"
