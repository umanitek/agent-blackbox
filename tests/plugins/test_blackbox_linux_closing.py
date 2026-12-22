"""What the Linux sandbox closes as a whole folder, what no agent starts without, and the one setting that
accepts a place open (the manager's decision of 2026-12-17).

A file's cover is lost when a program outside saves the file; a folder's cover is not. And a kernel that
refuses to close a place must not leave an agent beside Blackbox's own files, its hooks or a key, unless the
person accepted that one place.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from plugins.blackbox import audit
from plugins.blackbox.shields.contract import ShieldMode
from plugins.blackbox.shields.files import sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import api, section
from plugins.blackbox.shields.files.sandbox.permissions.model import Access, FolderRule, Mode, Rule, Scope, Settings
from plugins.blackbox.shields.files.sandbox.platform.linux import closing, probe, profile


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = Path(os.path.realpath(tmp_path)) / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    monkeypatch.setattr(probe, "probe", lambda *_args, **_kw: {"must_close": True})
    return home


def _policy(home: Path, settings: Settings = Settings()) -> list[str]:
    places = sandbox.policy(ShieldMode(enabled=True, options={"protected": ("~/Taxes",)}))
    return profile.render(places, "sha256:00", permissions.allowances(settings), str(home), "/run/user/1000").splitlines()


def test_a_settings_folder_is_closed_whole_and_its_file_has_no_cover_to_lose(home):
    lines = _policy(home, Settings(rules=(Rule("shell-startup", Mode.BLOCK),)))   # DEC-265: open by default
    assert f"ro {home}/.config/git" in lines and f"startup-ro {home}/.config/git/config" not in lines
    assert f"ro {home}/.copilot/hooks" in lines and f"must-close {home}/.copilot/hooks" in lines
    assert any(line.endswith(f"{home}/.bashrc") for line in lines), "a file in the home folder keeps its own"


def test_a_folder_inside_a_closed_one_keeps_its_own_cover():
    """A save does not lose a folder's cover, and this list is each system's own."""
    lines = ["startup-ro /h/.config/systemd/user", "startup-ro /h/.config/systemd/user.conf", "hide-file /h/.config/systemd/key", "ro /h"]
    assert closing.apart(lines, ("/h/.config/systemd",), ("/h/.config/systemd/user",)) == [lines[0], lines[2], lines[3]]


def test_a_folder_that_is_a_link_keeps_the_covers_of_its_files(home):
    """The folder it points at may be the repository the agent works in."""
    (home / "dotfiles" / "git").mkdir(parents=True)
    (home / ".config").mkdir()
    (home / ".config" / "git").symlink_to(home / "dotfiles" / "git")
    lines = _policy(home)
    assert not any(line in (f"ro {home}/.config/git", f"ro {home}/dotfiles/git") for line in lines)
    assert f"startup-ro {home}/dotfiles/git/config" in lines


def test_history_is_hidden_by_its_folder_but_never_a_persons_plugins_with_it(home):
    zsh = home / ".local" / "share" / "zsh"
    zsh.mkdir(parents=True)
    for name in ("history", "history.new"):   # zsh saves through the second
        (zsh / name).write_text("secret\n", encoding="utf-8")
    assert f"hide-dir {zsh}" in _policy(home) and f"hide-dir {home}/.local/share/atuin" in _policy(home)
    (zsh / "plugins").mkdir()
    lines = _policy(home)
    assert f"hide-dir {zsh}" not in lines and f"hide-file {zsh}/history" in lines


def test_what_no_agent_starts_without(home):
    (home / ".ssh").mkdir()
    (home / ".ssh" / "work").write_text("key\n", encoding="utf-8")
    must = {line.partition(" ")[2] for line in _policy(home) if line.startswith("must-close")}
    for place in (".hermes/blackbox", ".hermes/config.yaml", ".hermes/.env", ".claude/settings.json", "Taxes", ".ssh/work", ".ssh/*.pem",
                  ".aws/credentials", ".hermes/blackbox/sandbox/canary"):
        assert f"{home}/{place}" in must, place
    for place in (".bash_history", ".bashrc", ".config/systemd/user", ".local/share/atuin/*"):
        assert f"{home}/{place}" not in must, place


def test_an_older_launcher_is_never_given_a_line_it_refuses(home, monkeypatch):
    monkeypatch.setattr(probe, "probe", lambda *_args, **_kw: {})
    assert not any(line.startswith(("must-close", "accept-open")) for line in _policy(home, Settings(open_places=("~/odd",))))


def test_an_accepted_place_reaches_the_launcher(home):
    assert f"accept-open {home}/odd" in _policy(home, Settings(open_places=("~/odd",)))


def test_accepting_a_place_waits_for_the_person_and_taking_it_back_does_not():
    before, after = {}, {"open_places": ["~/odd"]}
    assert any("~/odd can not be closed" in reason for reason in permissions.section_weakening(after)), "the settings route"
    assert any("~/odd" in reason for reason in api.API_WEAKENING["open-place-accept"]({"path": "~/odd"})), "the page's button"
    assert permissions.section_weakening(before) == []
    assert api.API_WEAKENING["open-place-clear"]({"path": "~/odd"}) == []


def test_the_setting_is_one_spelling_and_survives_every_other_change():
    errors: list[str] = []
    assert section.parse({"open_places": ["~/a/../odd"]}, errors).open_places == () and errors
    stored = Settings(open_places=("~/odd",))
    assert section.parse(section.as_section(stored), errors := []).open_places == ("~/odd",) and not errors
    rule, folder = Rule("docker", Mode.ALLOW), FolderRule("~/x", Access.NONE)
    for changed in (api._with_rule(stored, rule), api._without_rule(stored, Rule("docker", Mode.BLOCK, Scope())), api._with_folder(stored, folder),
                    api._without_folder(stored, folder), section.with_legacy(stored)):
        assert changed.open_places == ("~/odd",)


def test_the_page_offers_a_place_that_was_not_closed_until_it_is_accepted(home, monkeypatch):
    audit.record_for("agent-sandbox", event="sandbox_cover_lost", detail={"place": f"{home}/odd", "result": "not-started"})
    audit.record_for("agent-sandbox", event="sandbox_cover_lost", detail={"place": f"{home}/.bashrc", "result": "closed"})
    assert api.view()["not_closed"] == [{"path": "~/odd", "refused": True}]
    monkeypatch.setattr(api, "current", lambda: Settings(open_places=("~/odd",)))
    assert api.view()["not_closed"] == [] and api.view()["open_places"] == [{"path": "~/odd"}]


def test_every_folder_above_one_closed_whole_is_pinned_up_to_the_home_folder(home, monkeypatch):
    """Not left to the pins other places bring: with no hook or history place there, they are still made."""
    monkeypatch.setattr(sandbox, "policy", lambda mode: sandbox.places.build([], [], [], str(home / "canary")))
    lines = set(_policy(home))
    for folder in (".config/git", ".config/opencode/plugins/blackbox", "Documents/Cline/Hooks", ".local/share/atuin", ".snap"):
        path = home / folder
        assert f"ro {path}" in lines or f"hide-dir {path}" in lines, folder
        for parent in [*path.parents][: len(Path(folder).parts)]:
            assert f"pin {parent}" in lines, (folder, parent)


def test_a_save_of_any_other_rule_keeps_the_accepted_places(monkeypatch):
    """The section's writer writes back only the lists it is asked for: an accepted place went with the next save."""
    stored = {"permissions": [{"permission": "docker", "mode": "block"}], "open_places": ["~/odd"]}
    monkeypatch.setattr(section, "shield_entry", lambda: {section.SECTION: stored})
    changed = section.as_section(api._with_rule(section.current(), Rule("docker", Mode.ASK)))
    errors: list[str] = []
    written = section.validate_section(changed, errors)
    assert not errors and written[section.OPEN_PLACES] == ["~/odd"] and written[section.RULES] == [{"permission": "docker", "mode": "ask"}]
    # taking the last one back is written too: an empty list, never a missing key (the writer deep-merges a section)
    assert section.validate_section({**changed, "open_places": []}, []).get(section.OPEN_PLACES) == []


def test_accepting_a_place_is_still_held_beside_a_rule_that_loosens():
    reasons = permissions.section_weakening({"permissions": [{"permission": "docker", "mode": "allow"}], "open_places": ["~/odd"]})
    assert any("~/odd can not be closed" in reason for reason in reasons) and any("Docker" in reason for reason in reasons), reasons


def _stored_with(monkeypatch, section_value):
    monkeypatch.setattr(section, "shield_entry", lambda: {section.SECTION: section_value})


def test_an_accepted_place_that_no_longer_reads_cleanly_is_listed_and_kept_through_other_saves(monkeypatch):
    """Like a rule whose project folder became a link: not in force, shown, kept until the person takes it out."""
    odd = "~/a/../odd"   # not the one spelling any more
    _stored_with(monkeypatch, {"permissions": [{"permission": "docker", "mode": "block"}], "open_places": ["~/kept", odd]})
    assert section.current().open_places == ("~/kept",)
    listed = [row for row in section.unread() if row.key == section.OPEN_PLACES]
    assert [row.row for row in listed] == [odd] and listed[0].as_json()["list"] == section.OPEN_PLACES
    changed = section.as_section(api._with_rule(section.current(), Rule("docker", Mode.ASK)))
    errors: list[str] = []
    assert section.validate_section(changed, errors)[section.OPEN_PLACES] == ["~/kept", odd] and not errors
    assert section.validate_section({**changed, section.REMOVE: [listed[0].id]}, [])[section.OPEN_PLACES] == ["~/kept"]


def test_the_page_takes_an_unreadable_accepted_place_out_by_its_id_or_its_words(monkeypatch):
    odd = "~/a/../odd"
    _stored_with(monkeypatch, {"open_places": [odd]})
    row = next(row for row in section.unread() if row.key == section.OPEN_PLACES)
    for body in ({"row": row.id}, {"path": odd}):
        assert api._section("open-place-clear", body)[section.REMOVE] == [row.id], body



def test_taking_back_the_last_accepted_place_closes_it_again(monkeypatch):
    """FIX-PENDING (A2 F2, found by the v1 permission card's test): the settings writer deep-merges a section, so a
    write that leaves ``open_places`` out keeps the stored list. Taking back the LAST accepted place wrote no list:
    the page said "Saved" and the place stayed open to agents. Through the real endpoints and the real writer."""
    monkeypatch.setattr(sandbox, "sync", lambda *_a: {})
    accept, clear = api.API_WRITES["open-place-accept"], api.API_WRITES["open-place-clear"]
    accept(None, {"path": "/srv/shared"})
    assert section.current().open_places == ("/srv/shared",)
    clear(None, {"path": "/srv/shared"})
    assert section.current().open_places == ()
