"""macOS: the folder root hands the helper's plan key to (Set up's ``--key-for``) is the account's own, read from the
password database, never from ``$HOME`` (security sweep of the 1.10 line, finding 3, macOS side).

``$HOME`` is the caller's to set: an agent that starts Set up with ``HOME=/tmp/mine`` would have root write the plan
key there, and with the key it could sign plans that steer root's firewall and DNS. ``account_key_folder`` reads the
account's home from the password database (``pwd.getpwuid(os.getuid())``); ``user_key_folder`` keeps reading ``$HOME``
for everything that only reads the key as the person (and for the tests, whose ``HOME`` is a temp folder).
"""

from __future__ import annotations

import os
import pwd
from pathlib import Path

from plugins.blackbox.kernel.system_helper.platform import macos

KEY_FOLDER = Path("Library") / "Application Support" / "Blackbox" / "helper"


def test_the_account_key_folder_ignores_a_home_the_caller_set(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "agent-chosen"))
    account = Path(pwd.getpwuid(os.getuid()).pw_dir)
    assert macos.account_key_folder() == account / KEY_FOLDER
    assert macos.user_key_folder() == tmp_path / "agent-chosen" / KEY_FOLDER   # what the person's reads still use


def test_an_account_the_password_database_does_not_know_has_no_key_folder(monkeypatch):
    def unknown(uid):
        raise KeyError(uid)
    monkeypatch.setattr(pwd, "getpwuid", unknown)
    assert macos.account_key_folder() is None


def test_an_account_home_that_is_not_an_absolute_folder_has_no_key_folder(monkeypatch):
    for home in ("", "relative/home", "/"):
        monkeypatch.setattr(pwd, "getpwuid", lambda uid, home=home: pwd.struct_passwd(
            ("someone", "*", uid, 20, "", home, "/bin/zsh")))
        assert macos.account_key_folder() is None, home
