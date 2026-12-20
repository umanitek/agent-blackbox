"""The helper link's key folder reached through a link out of the person's home is refused and SAID.

BB-LINUX-099 (the real cause of BB-LINUX-PENDING-606ca6, the Linux tester's round 13): with
``~/.config`` linked to ``/root/.config`` the key gave "Permission denied", the dashboard served
unsigned plans, the root helper obeyed none, the incident report went silent and every sandboxed agent
started with no network, and nothing told the person why. A program running as the person can always
link or delete a folder in their home, so no place there is safe from it: what the fix guarantees is
that it is never silent. The key is read only along a walk that follows a link inside the home (a
dotfiles set-up) and refuses one leading out, and the dashboard raises one HIGH finding naming it.
"""

from __future__ import annotations

import os
import sys

import pytest

from plugins.blackbox.kernel import system_helper
from plugins.blackbox.kernel.system_helper.platform import linux as linux_helper
from plugins.blackbox.shields import helper_link

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX links")


@pytest.fixture()
def home(tmp_path, monkeypatch):
    home = tmp_path.resolve() / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(system_helper, "user_key_folder", linux_helper.user_key_folder)
    monkeypatch.setattr(helper_link.system_helper, "key_folder_problem", linux_helper.key_folder_problem, raising=False)
    return home


def _install_key(folder):
    folder.mkdir(parents=True)
    key = os.urandom(helper_link.KEY_BYTES)
    (folder / system_helper.KEY_FILE_NAME).write_bytes(key)
    return key


def test_a_dotfiles_link_inside_the_home_is_followed(home):
    dotfiles = home / "dotfiles" / "config"
    key = _install_key(dotfiles / "blackbox" / "helper")
    (home / ".config").symlink_to(dotfiles)
    assert linux_helper.key_folder_problem() == ""
    assert helper_link.read_key() == key


def test_a_config_folder_on_another_disk_the_person_owns_is_followed(home, tmp_path):
    """The review's FIX FIRST on 59e487898b (b), decided: ~/.config -> /data/me/config, the person's own
    folder elsewhere, must work (home_folder::open_below's owner rule)."""
    elsewhere = tmp_path.resolve() / "data" / "config"
    key = _install_key(elsewhere / "blackbox" / "helper")
    (home / ".config").symlink_to(elsewhere)
    assert linux_helper.key_folder_problem() == ""
    assert helper_link.read_key() == key


def test_a_config_folder_linked_to_a_folder_root_owns_is_refused_and_named(home):
    (home / ".config").symlink_to("/etc")
    problem = linux_helper.key_folder_problem()
    assert "~/.config" in problem and "belongs to root" in problem, problem
    assert helper_link.read_key() is None


def test_an_unreadable_key_folder_raises_one_high_finding_per_episode(home, tmp_path, monkeypatch):
    (home / ".config").symlink_to(tmp_path.resolve() / "elsewhere")
    monkeypatch.setattr(helper_link.system_helper, "installed", lambda: True)
    found: list[dict] = []
    monkeypatch.setattr(helper_link, "_record_key_problem", lambda finding: found.append(finding), raising=False)
    for _ in range(3):
        assert helper_link.signed({"plan": 1}, {"nonce": "0" * 32}) == {"plan": 1}
    assert len(found) == 1, found
    assert found[0]["severity"] == "high" and "can not read its key" in found[0]["title"], found[0]
    assert "~/.config" in found[0]["evidence"]


@pytest.mark.parametrize("break_it, words", [
    (lambda folder: (folder / system_helper.KEY_FILE_NAME).unlink(), "no key"),
    (lambda folder: (folder / system_helper.KEY_FILE_NAME).write_bytes(b"short"), "5 bytes"),
    (lambda folder: os.chmod(folder, 0), "can not be read"),
])
def test_any_unreadable_key_raises_the_high_finding_naming_why(home, monkeypatch, break_it, words):
    """The review's FIX FIRST on 59e487898b (a): with no link at all (a key deleted, cut short, or its folder
    closed with chmod 000) the plans still went unsigned in silence."""
    folder = home / ".config" / "blackbox" / "helper"
    _install_key(folder)
    monkeypatch.setattr(helper_link.system_helper, "installed", lambda: True)
    found: list[dict] = []
    monkeypatch.setattr(helper_link, "_record_key_problem", lambda finding: found.append(finding), raising=False)
    break_it(folder)
    try:
        assert helper_link.signed({"plan": 1}, {"nonce": "0" * 32}) == {"plan": 1}
    finally:
        os.chmod(folder, 0o700)
    assert len(found) == 1 and words in found[0]["evidence"], found


def test_the_folder_the_key_is_read_from_is_the_one_judged_an_xdg_one_too(home, monkeypatch):
    """G10.3 (cycle 10's verifier): with the key in an XDG_CONFIG_HOME folder (the legacy place
    user_key_folder still reads), only the fixed folder was walked, so a link there went unjudged."""
    xdg = home / "xdg"
    _install_key(xdg / "blackbox" / "helper")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    assert linux_helper.user_key_folder() == xdg / "blackbox" / "helper", "precondition: the XDG folder is read"
    (home / "xdg" / "blackbox").rename(home / "moved")
    (home / "xdg" / "blackbox").symlink_to("/etc")
    problem = linux_helper.key_folder_problem()
    assert "~/xdg/blackbox" in problem and "belongs to root" in problem, problem


def test_a_clean_xdg_folder_with_the_key_raises_nothing_whatever_the_fixed_folder_holds(home, monkeypatch, tmp_path):
    """Cycle 12's verifier: a problem in the fixed folder was reported while the key was read from a
    clean XDG folder; and outside the home, an ordinary system link on the way (/data -> /mnt/data,
    root's) raised a false HIGH."""
    (home / ".config").symlink_to("/etc")   # the fixed folder has a problem
    xdg = tmp_path.resolve() / "elsewhere" / "config"
    _install_key(xdg / "blackbox" / "helper")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    assert linux_helper.key_folder_problem() == "", "the key's own folder is clean"


def test_the_folder_judged_is_always_the_one_the_key_is_read_from(home, monkeypatch, tmp_path):
    """Cycle 12's re-verifier: with a key behind a link to a folder another user owns AND a clean XDG
    folder holding its own key, the clean XDG folder cleared the check while user_key_folder still read
    the fixed (linked) folder's key: another user's key, with no problem named."""
    (home / ".config").symlink_to("/etc")   # root's folder
    monkeypatch.setattr(linux_helper.Path, "exists", lambda self: str(self).endswith("plan.key") or self == home)
    xdg = tmp_path.resolve() / "elsewhere" / "config"
    _install_key(xdg / "blackbox" / "helper")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))
    assert "belongs to root" in linux_helper.key_folder_problem()


def test_an_xdg_folder_spelled_through_dotdot_is_judged_where_it_really_is(home, monkeypatch, tmp_path):
    """Cycle 12's verifier: XDG_CONFIG_HOME=/home/me/../other/.config passed the inside-the-home test by
    its spelling, so a folder another user owns was never checked for its owner."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home) + "/.." * 30 + "/etc")
    judged: list = []
    monkeypatch.setattr(linux_helper, "_owner_problem", lambda folder, owner: judged.append(folder) or "")
    linux_helper.key_folder_problem()
    assert judged == [linux_helper.Path(linux_helper.os.path.realpath("/etc")) / "blackbox" / "helper"], "judged where it really is"
