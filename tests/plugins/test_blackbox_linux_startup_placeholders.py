"""The startup files an agent could plant are closed even when missing (security finding, HIGH).

A sandboxed agent could create a missing ``~/.profile``, ``~/.bash_profile``, ``~/.ssh/rc`` or
``~/.config/fish/config.fish``, and it ran outside the sandbox at the person's next login: the
launcher closes only a place that exists. Blackbox now makes each missing one first: empty where an
empty file changes nothing, else with a fixed content that does exactly what the file's absence does.

Contracts:
* every one of those files gets a placeholder; the shell's own reading stays the same (a real
  ``bash -l`` still reads ``~/.profile`` through the ``.bash_profile`` placeholder);
* an uninstall removes a placeholder still holding exactly what Blackbox wrote, and keeps one the
  person changed.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders

PLANTABLE = (".profile", ".bash_profile", ".bash_login", ".ssh/rc", ".config/fish/config.fish")


def _places(home):
    return build([], [], [], str(home / "canary"), is_folder=lambda _path: True,
                 startup=([], [str(home / name) for name in PLANTABLE], []))


def test_every_plantable_startup_file_gets_a_placeholder_and_an_uninstall_takes_back_only_untouched_ones(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    manifest = tmp_path / placeholders.MANIFEST
    made = placeholders.ensure(_places(home), str(home), manifest)
    for name in PLANTABLE:
        path = home / name
        assert str(path) in made and path.is_file(), name
        assert path.read_text(encoding="utf-8") == placeholders.EQUIVALENT_FILES.get(name, ""), name
    assert oct((home / ".ssh").stat().st_mode & 0o777) == "0o700"
    (home / ".profile").write_text("export EDITOR=vim\n", encoding="utf-8")
    (home / ".bash_login").write_text(placeholders.EQUIVALENT_FILES[".bash_login"] + "echo mine\n", encoding="utf-8")
    gone = placeholders.remove(manifest, str(home))
    assert (home / ".profile").exists() and (home / ".bash_login").exists(), "the person's changes stay"
    for name in (".bash_profile", ".ssh/rc", ".config/fish/config.fish"):
        assert str(home / name) in gone and not (home / name).exists(), name


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_a_login_shell_reads_profile_through_the_placeholders_as_it_does_without_them(tmp_path):
    def login(home):
        return subprocess.run([shutil.which("bash"), "-lc", "echo ${MARK:-unset}"], capture_output=True, text=True, timeout=30,
                              env={"HOME": str(home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}, check=False).stdout.strip()
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / ".profile").write_text("export MARK=profile-read\n", encoding="utf-8")
    assert login(plain) == "profile-read", "the control: bash -l reads .profile when there is no .bash_profile"
    held = tmp_path / "held"
    held.mkdir()
    (held / ".profile").write_text("export MARK=profile-read\n", encoding="utf-8")
    placeholders.ensure(_places(held), str(held), tmp_path / "m.json")
    assert (held / ".bash_profile").exists() and (held / ".bash_login").exists()
    assert login(held) == "profile-read", "through the placeholders, exactly as without them"


def test_placeholders_have_their_own_mode_whatever_the_umask(tmp_path):
    """Review (LES-206 class): under Fedora's and RHEL's umask 002 the placeholders came out 0664,
    and ssh(1) refuses a group-writable ~/.ssh/config: a person who had none found ssh stopped."""
    home = tmp_path / "home"
    home.mkdir()
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True,
                   startup=([], [str(home / name) for name in (*PLANTABLE, ".ssh/config", ".ssh/environment")], []))
    old = os.umask(0o002)
    try:
        placeholders.ensure(places, str(home), tmp_path / "m.json")
    finally:
        os.umask(old)
    for name in (".ssh/config", ".ssh/environment", ".ssh/rc"):
        assert (home / name).stat().st_mode & 0o777 == 0o600, name
    for name in (".profile", ".bash_profile", ".config/fish/config.fish"):
        assert (home / name).stat().st_mode & 0o777 == 0o644, name


def test_a_placeholder_is_never_made_through_a_link(tmp_path):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    target = tmp_path / "elsewhere"
    (home / ".ssh" / "rc").symlink_to(target)   # dangling: lexists says present, so it is left alone
    placeholders.ensure(_places(home), str(home), tmp_path / "m.json")
    assert not target.exists() and (home / ".ssh" / "rc").is_symlink()


def test_a_placeholder_whose_write_fails_is_taken_back(tmp_path, monkeypatch):
    """Review: a full disk after the create left an empty .bash_profile (bash then stops reading
    .profile), unrecorded. The file is removed and nothing is recorded."""
    home = tmp_path / "home"
    home.mkdir()
    real_write = os.write
    def full_disk(fd, data):
        if data:
            raise OSError(28, "No space left on device")
        return real_write(fd, data)
    monkeypatch.setattr(placeholders.os, "write", full_disk)
    made = placeholders.ensure(_places(home), str(home), tmp_path / "m.json")
    assert not (home / ".bash_profile").exists() and str(home / ".bash_profile") not in made
    assert (home / ".profile").exists(), "an empty one needed no write"



def test_a_placeholder_is_never_made_through_a_link_into_a_folder_the_person_does_not_own(tmp_path, monkeypatch):
    """G21.2 (CWE-59): ``~/.config`` made a link into a folder the person does NOT own gets no
    placeholder written there; each part below home is opened without following such a link, and
    the placeholder is skipped (the hooks and the watch still cover it). Root follows no link."""
    home = tmp_path / "home"
    home.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (home / ".config").symlink_to(elsewhere)
    for person in (os.getuid() + 1, 0):
        monkeypatch.setattr(placeholders.os, "getuid", lambda person=person: person)
        made = placeholders.ensure(_places(home), str(home), tmp_path / f"m{person}.json")
        assert list(elsewhere.iterdir()) == [], f"written through the linked ~/.config as uid {person}"
        assert not any(path.startswith(str(home / ".config")) for path in made)
        assert (home / ".profile").exists(), "the other placeholders are still made"


def test_a_linked_config_folder_gets_nothing_written_through_it_and_says_so(tmp_path, caplog):
    """BB-LINUX-080 (High, the Linux tester's round 7): with ~/.config replaced by a link to another
    folder the person (and so an agent) owns, ONE sandbox start wrote 14 placeholders through the
    link. A link below the home is never followed: nothing is written there, and the start says it
    could not place them (the hooks still refuse the writes)."""
    home = tmp_path / "home"
    home.mkdir()
    chosen = tmp_path / "chosen-by-the-agent"
    chosen.mkdir()
    (home / ".config").symlink_to(chosen)
    with caplog.at_level("WARNING"):
        made = placeholders.ensure(_places(home), str(home), tmp_path / "m.json")
    assert list(chosen.iterdir()) == [], "written through the linked ~/.config"
    assert not any(path.startswith(str(home / ".config")) for path in made)
    assert "could not place" in caplog.text and ".config" in caplog.text
    assert str(home / ".profile") in made, "the placeholders the link does not cover are still made"

def test_places_left_without_a_placeholder_are_on_the_status_page(tmp_path, monkeypatch):
    """Review of DEC-199: a place the start could not give a placeholder (a linked ~/.config) is
    named on the sandbox's status rows, not only in the log; a later start that places them clears it."""
    from plugins.blackbox.shields.files.sandbox.platform import linux as linux_platform
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe

    monkeypatch.setattr(probe, "layers", lambda *_a, **_k: [{"layer": "files", "enforced": "yes", "note": "ok"}])
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    chosen = tmp_path / "chosen-by-the-agent"
    chosen.mkdir()
    (home / ".config").symlink_to(chosen)
    state = tmp_path / "state"
    state.mkdir()
    placeholders.ensure(_places(home), str(home), state / placeholders.MANIFEST)
    row = {r["layer"]: r for r in linux_platform.layers(state)}["startup-placeholders"]
    assert row["enforced"] == "no" and "~/.config" in row["note"], row
    (home / ".config").unlink()
    placeholders.ensure(_places(home), str(home), state / placeholders.MANIFEST)
    assert {r["layer"]: r for r in linux_platform.layers(state)}["startup-placeholders"]["enforced"] == "yes"


def test_an_uninstall_never_removes_through_a_link_into_a_folder_the_person_does_not_own(tmp_path, monkeypatch):
    """G21.2: a placeholder recorded under ``~/.config`` is not taken back once ``~/.config`` is a
    link into a folder the person does not own: the empty file there is not Blackbox's."""
    home = tmp_path / "home"
    home.mkdir()
    manifest = tmp_path / "m.json"
    placeholders.ensure(_places(home), str(home), manifest)
    assert (home / ".config/fish/config.fish").exists()
    shutil.rmtree(home / ".config")
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "fish").mkdir(parents=True)
    (elsewhere / "fish" / "config.fish").write_text("", encoding="utf-8")
    (home / ".config").symlink_to(elsewhere)
    someone_else = os.getuid() + 1
    monkeypatch.setattr(placeholders.os, "getuid", lambda: someone_else)
    gone = placeholders.remove(manifest, str(home))
    assert (elsewhere / "fish" / "config.fish").exists(), "removed through the linked ~/.config"
    assert str(home / ".profile") in gone
