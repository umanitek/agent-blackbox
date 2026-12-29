"""Linux: the folder root hands the helper's plan key to (Set up's ``--key-for``) is the account's own, read from the
password database, never from ``$HOME`` or ``$XDG_CONFIG_HOME`` (security sweep of the 1.10 line, finding 3, Linux
side; the macOS side is ``test_blackbox_system_helper_macos_account_home.py``).

Both variables are the caller's to set: an agent that starts Set up with ``HOME=/tmp/mine``, or with
``XDG_CONFIG_HOME`` pointing at a folder of its own that holds a planted ``plan.key``, would have root write the plan
key there. With the key it could sign plans that steer root's firewall and DNS. ``account_key_folder`` is the fixed
folder (``~/.config/blackbox/helper``, BB-LINUX-094) below the account's passwd home; ``user_key_folder`` keeps
reading ``$HOME`` and the old XDG place for everything that only reads the key as the person.
"""

from __future__ import annotations

import os
import pwd
from pathlib import Path

from plugins.blackbox.kernel.system_helper.platform import linux

KEY_FOLDER = Path(".config") / "blackbox" / "helper"


def test_the_account_key_folder_ignores_a_home_the_caller_set(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "agent-chosen"))
    account = Path(pwd.getpwuid(os.getuid()).pw_dir)
    assert linux.account_key_folder() == account / KEY_FOLDER
    assert linux.user_key_folder() == tmp_path / "agent-chosen" / KEY_FOLDER   # what the person's reads still use


def test_the_account_key_folder_ignores_an_xdg_folder_holding_a_planted_key(tmp_path, monkeypatch):
    planted = tmp_path / "mine" / "blackbox" / "helper"
    planted.mkdir(parents=True)
    (planted / "plan.key").write_bytes(b"not the real key")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "mine"))
    assert linux.account_key_folder() == Path(pwd.getpwuid(os.getuid()).pw_dir) / KEY_FOLDER


def test_an_account_the_password_database_does_not_know_has_no_key_folder(monkeypatch):
    def unknown(uid):
        raise KeyError(uid)
    monkeypatch.setattr(pwd, "getpwuid", unknown)
    assert linux.account_key_folder() is None


def test_an_account_home_that_is_not_an_absolute_folder_has_no_key_folder(monkeypatch):
    for home in ("", "relative/home", "/"):
        monkeypatch.setattr(pwd, "getpwuid", lambda uid, home=home: pwd.struct_passwd(
            ("someone", "*", uid, 100, "", home, "/bin/bash")))
        assert linux.account_key_folder() is None, home


def test_on_linux_the_facade_hands_out_linuxs_account_key_folder():
    """Until Linux had one, the facade's ``account_key_folder`` was None there and Set up refused (LES-160)."""
    import sys

    import pytest

    if not sys.platform.startswith("linux"):
        pytest.skip("the facade loads Linux's module on Linux")
    from plugins.blackbox.kernel import system_helper
    assert system_helper.account_key_folder is linux.account_key_folder
