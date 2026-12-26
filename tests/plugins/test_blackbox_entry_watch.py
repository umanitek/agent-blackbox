"""Blackbox's entry gone from Hermes's or OpenClaw's settings is said and put back (DEC-424).

Contracts, on both kinds of agent, whoever took the entry out (an update, an editor, another program):

* gone, and not switched off through Blackbox: put back at the next look whatever ``auto_attach`` says, one HIGH finding
  and one notice that tells the person to restart what started in between;
* switched off through Blackbox (its page, its command): stays off, nothing said, also while the switch is being made;
* settings that can not be read: said once, never written; an entry that can not be put back: said once, tried again;
* Blackbox's own upgrade, and an install from before this watch, say nothing;
* a look by a process that records nothing (a Hermes session's own sweep) leaves its report for the dashboard.
"""

from __future__ import annotations

import json
import os
import shutil

import pytest

try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:  # older Hermes
    import yaml

from _blackbox_loader import load_blackbox

attach = load_blackbox("attach")
audit = load_blackbox("audit")
config_mod = load_blackbox("kernel.config")
constants = load_blackbox("kernel.constants")
coverage = load_blackbox("attach.coverage")
declined = load_blackbox("attach.declined")
entry_reports = load_blackbox("dashboard.background.entry_reports")
entry_watch = load_blackbox("attach.entry_watch")
hermes_homes = load_blackbox("attach.hermes_homes")
openclaw_bridge = load_blackbox("attach.openclaw_bridge")
plugin_copy = load_blackbox("attach.plugin_copy")
rescan = load_blackbox("attach.rescan")
sweep = load_blackbox("attach.sweep")
wording = load_blackbox("notify.wording")

KINDS = ("hermes", "openclaw")


class Machine:
    """One Hermes home and one OpenClaw workspace, both protected, and the dashboard's sweep over them."""

    def __init__(self, home, blackbox_home):
        self.homes = {"hermes": home / ".hermes", "openclaw": home / ".openclaw"}
        self.files = {"hermes": self.homes["hermes"] / "config.yaml", "openclaw": self.homes["openclaw"] / "openclaw.json"}
        self.blackbox_home = blackbox_home
        self.restart_dashboard()

    def restart_dashboard(self):
        entry_watch.WATCH.reset()
        self.sweep = rescan.AgentRescan(stopped=lambda: False, report=entry_reports.record)

    def load(self, kind):
        text = self.files[kind].read_text(encoding="utf-8")
        return yaml.safe_load(text) if kind == "hermes" else json.loads(text)

    def save(self, kind, data):
        self.files[kind].write_text(yaml.safe_dump(data) if kind == "hermes" else json.dumps(data), encoding="utf-8")

    def take_out(self, kind):
        """Blackbox's entry gone, everything else kept."""
        data = self.load(kind)
        if kind == "hermes":
            data["plugins"]["enabled"].remove("blackbox")
        else:
            del data["plugins"]["entries"]["blackbox"]
        self.save(kind, data)

    def on(self, kind):
        return attach.is_attached(kind, self.homes[kind])

    def said(self, identifier=entry_watch.ENTRY_LOST_ID):
        return [row for row in audit.read_findings(limit=50) if row["identifier"] == identifier]


@pytest.fixture(params=[False, True], ids=["auto-attach-off", "auto-attach-on"])
def auto_attach(request):
    return request.param


@pytest.fixture
def machine(tmp_path, monkeypatch, auto_attach):
    home = tmp_path / "home"
    (home / ".hermes").mkdir(parents=True)
    (home / ".openclaw").mkdir()
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    for name in ("BLACKBOX_AUTO_ATTACH", "OPENCLAW_CONFIG_PATH", "OPENCLAW_STATE_DIR", "OPENCLAW_HOME"):
        monkeypatch.delenv(name, raising=False)
    # A two-file stand-in for the plugin attach copies: copying the real one takes seconds a test.
    source = tmp_path / "source"
    (source / "integrations" / "openclaw").mkdir(parents=True)
    (source / "__init__.py").write_text("# Blackbox\n", encoding="utf-8")
    monkeypatch.setattr(plugin_copy, "_plugin_source_dir", lambda: source)
    monkeypatch.setattr(openclaw_bridge, "_openclaw_load_paths_entry", lambda: str(source / "integrations" / "openclaw"))
    settings = config_mod.BlackboxConfig(auto_attach=auto_attach)
    for module in (sweep, rescan):
        monkeypatch.setattr(module, "load_blackbox_config", lambda: settings)
    found = Machine(home, tmp_path / "bb")
    found.save("hermes", {"model": "mine", "plugins": {"enabled": ["other"]}})
    found.save("openclaw", {"mine": "kept", "plugins": {}})
    assert attach.attach_all(explicit=True)["count"] == 2
    found.sweep.once()
    assert not found.said()
    return found


@pytest.mark.parametrize("kind", KINDS)
def test_an_entry_taken_out_is_put_back_at_the_next_look_and_said_once(machine, kind):
    machine.take_out(kind)
    machine.sweep.once()
    assert machine.on(kind)
    machine.sweep.once()
    [row] = machine.said()
    assert (row["severity"], row["framework"], row["source"]) == ("high", kind, "custom")
    assert "put it back" in row["evidence"] and "Restart" in row["advice"]
    kept = machine.load(kind)
    assert kept["model"] == "mine" and "other" in kept["plugins"]["enabled"] if kind == "hermes" else kept["mine"] == "kept"


@pytest.mark.parametrize("kind", KINDS)
def test_an_attach_says_whether_it_put_the_entry_in(machine, kind):
    """The report of a removal an attach finds (``WATCH.attach_again``) rests on this one key of the attach's row (BB-369)."""
    attach_one = {"hermes": attach.attach_hermes, "openclaw": attach.attach_openclaw}[kind]
    assert not attach_one(machine.homes[kind]).get("enabled"), "it was in place"
    machine.take_out(kind)
    assert attach_one(machine.homes[kind])["enabled"] is True
    assert not attach_one(machine.homes[kind]).get("enabled"), "it is in place again"


@pytest.mark.parametrize("kind", KINDS)
def test_the_notice_says_what_happened_and_what_to_do(machine, kind):
    machine.take_out(kind)
    machine.sweep.once()
    notice = wording.finding(machine.said()[0])
    assert notice.title.startswith("Blackbox was removed from " + ("Hermes" if kind == "hermes" else "OpenClaw"))
    assert notice.level == "critical" and "Restart" in notice.body and "tried to" not in notice.body


@pytest.mark.parametrize("kind", KINDS)
def test_each_removal_is_said(machine, kind):
    for _ in range(2):
        machine.take_out(kind)
        machine.sweep.once()
    assert len(machine.said()) == 2 and machine.on(kind)


def _taken_out_before(machine, monkeypatch, kind, module, name):
    """*kind*'s entry goes, once, just before *module*'s *name* runs in the round."""
    real, left = getattr(module, name), [kind]

    def later(*args, **kwargs):
        if left and (name != "set_protection" or args[0] == kind):
            machine.take_out(left.pop())
        return real(*args, **kwargs)
    monkeypatch.setattr(module, name, later)
    return left


@pytest.mark.parametrize("module, name", [(rescan, "load_blackbox_config_snapshot"), (coverage, "set_protection")],
                         ids=["after the look", "as the round attaches again"])
@pytest.mark.parametrize("kind", KINDS)
def test_an_entry_taken_out_during_the_minute_round_is_said_once(machine, monkeypatch, kind, module, name):
    """BB-369: the round that attaches every agent again put the entry back itself, after the look, and said nothing."""
    newly = len(coverage.RECENT.recent())
    left = _taken_out_before(machine, monkeypatch, kind, module, name)
    machine.sweep.once(force=True)
    assert not left
    machine.sweep.once()
    assert machine.on(kind)
    [row] = machine.said()
    assert row["framework"] == kind and "put it back" in row["evidence"]
    assert len(coverage.RECENT.recent()) == newly   # it was protected all along: not announced as a new agent


@pytest.mark.parametrize("kind", KINDS)
def test_an_entry_taken_out_during_another_automatic_attach_is_said_once(machine, monkeypatch, kind, auto_attach):
    """``attach_all`` without the person's word: the dashboard's start, a session's own sweep, "protect every agent"."""
    left = _taken_out_before(machine, monkeypatch, kind, sweep, "automatic_targets")
    attach.attach_all()
    assert not left
    machine.sweep.once()
    machine.sweep.once()
    assert machine.on(kind) and [row["framework"] for row in machine.said()] == [kind]


def test_an_entry_that_could_not_be_put_back_during_the_round_is_said_once_until_it_is(machine, monkeypatch):
    """The round's own attach fails: the next look says it, and says so again only once it is back."""
    left = _taken_out_before(machine, monkeypatch, "hermes", coverage, "set_protection")
    real = hermes_homes._switch_on
    monkeypatch.setattr(hermes_homes, "_switch_on", lambda *a, **k: (_ for _ in ()).throw(OSError("read-only")))
    machine.sweep.once(force=True)
    machine.sweep.once()
    machine.sweep.once(force=True)
    assert not left and ["could not put it back" in row["evidence"] for row in machine.said()] == [True]
    monkeypatch.setattr(hermes_homes, "_switch_on", real)
    machine.sweep.once()
    assert machine.on("hermes") and len(machine.said()) == 2


@pytest.mark.parametrize("kind", KINDS)
def test_the_minute_round_says_nothing_when_nothing_was_taken_out(machine, kind, monkeypatch):
    """Also when the round rewrites the entry: OpenClaw keeps a copy of the person's settings in it."""
    changed = {**rescan.load_blackbox_config_snapshot(), "mode": "block"}
    monkeypatch.setattr(openclaw_bridge, "load_blackbox_config_snapshot", lambda: changed)
    machine.sweep.once(force=True)
    machine.sweep.once(force=True)
    assert machine.on(kind) and not machine.said()


def test_openclaw_told_not_to_load_the_entry_is_a_removal_too(machine):
    for change in ({"enabled": False}, None):
        data = machine.load("openclaw")
        if change:
            data["plugins"]["entries"]["blackbox"].update(change)
        else:
            data["plugins"]["allow"] = ["other"]
        machine.save("openclaw", data)
        machine.sweep.once()
        assert machine.on("openclaw")
    assert len(machine.said()) == 2


def test_hermes_told_not_to_load_the_plugin_is_a_removal_too(machine):
    """Hermes never loads a plugin its ``plugins.disabled`` names, also when ``plugins.enabled`` still does."""
    data = machine.load("hermes")
    data["plugins"]["disabled"] = ["another", "blackbox"]
    machine.save("hermes", data)
    assert not machine.on("hermes")
    machine.sweep.once()
    assert machine.on("hermes") and len(machine.said()) == 1
    assert machine.load("hermes")["plugins"]["disabled"] == ["another"]


@pytest.mark.parametrize("kind", KINDS)
def test_an_agent_switched_off_on_blackboxs_page_stays_off_and_nothing_is_said(machine, kind):
    [row] = attach.apply_switches([sweep.Switch(kind, str(machine.homes[kind]), False)])
    assert row["ok"]
    for _ in range(3):
        machine.sweep.once(force=True)
    assert not machine.on(kind) and not machine.said()
    attach.apply_switches([sweep.Switch(kind, str(machine.homes[kind]), True)])   # and on again: watched again
    machine.take_out(kind)
    machine.sweep.once()
    assert machine.on(kind) and len(machine.said()) == 1


@pytest.mark.parametrize("kind", KINDS)
def test_the_choice_is_on_record_before_the_entry_goes(machine, kind, monkeypatch):
    """``blackbox detach`` runs beside the dashboard: a look between its two writes must not undo it. Hermes keeps its
    entry (it is the ``blackbox`` command's, BB-244), so there the second write is the record of the detached home."""
    seen = []
    if kind == "hermes":
        module, writer = load_blackbox("kernel.protection_stop.command_only"), "keep"
        written = machine.homes[kind]
    else:
        module, writer = load_blackbox("attach.openclaw_bridge").yaml_files, "atomic_write"
        written = machine.files[kind]
    real = getattr(module, writer)

    def write(path, *args, **kwargs):
        real(path, *args, **kwargs)
        if path == written:
            seen.append(declined.is_declined(kind, machine.homes[kind]))
    monkeypatch.setattr(module, writer, write)
    assert sweep.set_protection(kind, str(machine.homes[kind]), False)["ok"]
    assert seen == [True]


def test_a_look_after_a_detach_puts_nothing_back_and_reports_nothing(machine):
    """A detached Hermes keeps Blackbox's entry for its command: the watch neither takes it as protected nor as lost,
    also from a new process, and also when the entry goes later."""
    assert attach.detach_hermes(machine.homes["hermes"])["ok"]
    before = machine.files["hermes"].read_text(encoding="utf-8")
    assert "blackbox" in machine.load("hermes")["plugins"]["enabled"]
    machine.sweep.once(force=True)
    machine.restart_dashboard()
    machine.sweep.once(force=True)
    assert not machine.on("hermes") and not machine.said()
    assert machine.files["hermes"].read_text(encoding="utf-8") == before
    machine.take_out("hermes")
    machine.sweep.once(force=True)
    assert not machine.on("hermes") and not machine.said()


def test_a_switch_off_that_failed_is_not_kept_as_the_persons_choice(machine):
    machine.files["openclaw"].write_text("{ not json", encoding="utf-8")
    assert not attach.detach_openclaw(machine.homes["openclaw"])["ok"]
    assert not declined.is_declined("openclaw", machine.homes["openclaw"])


@pytest.mark.parametrize("kind, broken", [("hermes", "plugins: [unclosed"), ("openclaw", "{ not json")])
def test_settings_that_can_not_be_read_are_said_once_and_never_written(machine, kind, broken):
    machine.files[kind].write_text(broken, encoding="utf-8")
    machine.sweep.once()
    assert not machine.said(entry_watch.UNREADABLE_ID), "one look may meet a file half written"
    for _ in range(3):
        machine.sweep.once(force=True)
    [row] = machine.said(entry_watch.UNREADABLE_ID)
    assert row["severity"] == "high" and "could not read" in row["evidence"] and "nothing was written" in row["evidence"]
    assert "could not read" in wording.finding(row).title
    assert machine.files[kind].read_text(encoding="utf-8") == broken and not machine.said()


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs a folder this user can not write")
def test_an_entry_that_can_not_be_put_back_is_said_once_and_tried_until_it_is(machine):
    machine.take_out("openclaw")
    machine.homes["openclaw"].chmod(0o555)
    try:
        for _ in range(3):
            machine.sweep.once()
        [row] = machine.said()
        assert "could not put it back" in row["evidence"] and not machine.on("openclaw")
    finally:
        machine.homes["openclaw"].chmod(0o755)
    machine.sweep.once()
    assert machine.on("openclaw")
    assert "put it back" in machine.said()[0]["evidence"] and len(machine.said()) == 2


def test_blackboxs_own_upgrade_says_nothing(machine):
    copy = machine.homes["hermes"] / "plugins" / "blackbox" / "__init__.py"
    copy.write_text("# an older Blackbox\n", encoding="utf-8")
    entry = machine.load("openclaw")
    entry["plugins"]["entries"]["blackbox"]["config"]["reportMinSeverity"] = "an older shape"
    machine.save("openclaw", entry)
    machine.restart_dashboard()
    assert attach.refresh_hermes(machine.homes["hermes"])["ok"]
    attach.attach_all()   # what the dashboard's start runs
    machine.sweep.once(force=True)
    assert machine.on("hermes") and machine.on("openclaw") and not machine.said()


@pytest.mark.parametrize("kind", KINDS)
def test_an_install_from_before_the_watch_is_taken_as_it_is_then_watched(machine, kind):
    for name in entry_watch.record.FILES:   # 1.9.2 kept neither file
        (machine.blackbox_home / name).unlink(missing_ok=True)
    machine.restart_dashboard()
    machine.sweep.once()
    assert not machine.said()
    machine.take_out(kind)
    machine.sweep.once()
    assert machine.on(kind) and len(machine.said()) == 1


def test_an_agent_blackbox_never_protected_is_not_a_removal(machine, auto_attach):
    profile = machine.homes["hermes"] / "profiles" / "new"
    profile.mkdir(parents=True)
    (profile / "config.yaml").write_text("model: x\n", encoding="utf-8")
    machine.sweep.once(force=True)
    assert attach.is_attached("hermes", profile) is auto_attach and not machine.said()


@pytest.mark.parametrize("kind", KINDS)
def test_a_removal_while_no_dashboard_ran_is_said_when_it_starts(machine, kind):
    machine.take_out(kind)
    machine.restart_dashboard()
    attach.attach_all()   # another process's sweep: it puts the entry back and has nobody to tell
    assert machine.on(kind) and not machine.said()
    machine.sweep.once()
    assert len(machine.said()) == 1


def test_a_report_that_can_not_be_kept_waits_and_the_sweep_goes_on(machine, monkeypatch):
    machine.take_out("openclaw")
    real = audit.record_for

    def refuse(*_a, **_k):
        raise OSError("disk full")
    monkeypatch.setattr(entry_reports.audit, "record_for", refuse)
    machine.sweep.once()
    assert machine.on("openclaw") and not machine.said()
    monkeypatch.setattr(entry_reports.audit, "record_for", real)
    machine.sweep.once()
    assert len(machine.said()) == 1


def test_trouble_with_one_agent_does_not_stop_the_others(machine, monkeypatch):
    real = entry_watch._settings_file

    def broken(kind, target):
        if kind == "hermes":
            raise RuntimeError("no")
        return real(kind, target)
    monkeypatch.setattr(entry_watch, "_settings_file", broken)
    machine.take_out("openclaw")
    machine.sweep.once()
    assert machine.on("openclaw") and len(machine.said()) == 1


@pytest.mark.parametrize("kind", KINDS)
def test_an_agent_whose_folder_was_deleted_is_no_removal_and_is_not_made_again(machine, kind):
    """The person deleted ~/.hermes: there is no agent any more, so nothing is said and no folder comes back."""
    shutil.rmtree(machine.homes[kind])
    machine.sweep.once()
    machine.sweep.once(force=True)
    attach.attach_all()   # `blackbox dashboard` at login
    machine.restart_dashboard()
    machine.sweep.once(force=True)
    assert not machine.said() and not machine.said(entry_watch.UNREADABLE_ID)
    assert not machine.homes[kind].exists()


@pytest.mark.parametrize("kind", KINDS)
def test_a_folder_that_comes_back_without_the_entry_is_a_removal(machine, kind):
    """Deleting the folder and making it again is no way round the watch."""
    shutil.rmtree(machine.homes[kind])
    machine.sweep.once()
    machine.homes[kind].mkdir()
    machine.save(kind, {"plugins": {}})
    machine.sweep.once()
    assert machine.on(kind) and len(machine.said()) == 1


def test_a_settings_file_deleted_in_a_folder_still_there_is_a_removal(machine):
    machine.files["hermes"].unlink()
    machine.sweep.once()
    assert machine.on("hermes") and len(machine.said()) == 1


def test_the_persons_own_attach_still_makes_the_default_home(machine):
    shutil.rmtree(machine.homes["hermes"])
    attach.attach_all(explicit=True)
    assert machine.on("hermes") and not machine.said()


def test_a_folder_that_can_not_be_looked_at_is_not_taken_as_deleted(machine, monkeypatch):
    real = os.stat

    def refused(path, *args, **kwargs):
        if str(path) == str(machine.homes["hermes"]):
            raise PermissionError(13, "refused")
        return real(path, *args, **kwargs)
    monkeypatch.setattr(sweep.os, "stat", refused)
    assert sweep.still_there([("hermes", machine.homes["hermes"])]) == [("hermes", machine.homes["hermes"])]


def test_reading_blackboxs_settings_makes_no_hermes_home(machine):
    """The dashboard reads them every few seconds, through Hermes's own reader, which makes the home it reads."""
    shutil.rmtree(machine.homes["hermes"])
    config_mod.load_blackbox_config()
    assert not machine.homes["hermes"].exists()


def test_a_home_on_a_drive_that_is_away_keeps_the_last_good_settings(tmp_path, monkeypatch):
    drive, link = tmp_path / "drive", tmp_path / "linked-home"
    drive.mkdir()
    link.symlink_to(drive)
    monkeypatch.setenv("HERMES_HOME", str(link))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (drive / "config.yaml").write_text(yaml.safe_dump({"plugins": {"entries": {"blackbox": {"mode": "block"}}}}), encoding="utf-8")
    assert config_mod.load_blackbox_config().mode == "block"
    drive.rename(tmp_path / "away")
    assert config_mod.load_blackbox_config().mode == "block"


def test_what_the_administrator_set_holds_without_a_hermes_home(tmp_path, monkeypatch):
    managed = tmp_path / "managed"
    managed.mkdir()
    (managed / "config.yaml").write_text(yaml.safe_dump({"plugins": {"entries": {"blackbox": {"mode": "block"}}}}), encoding="utf-8")
    monkeypatch.setenv("HERMES_MANAGED_DIR", str(managed))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "gone"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    assert config_mod.load_blackbox_config().mode == "block"
    assert not (tmp_path / "gone").exists()


def test_asking_for_the_agents_model_makes_no_hermes_home(tmp_path, monkeypatch):
    """The child that asks runs Hermes's own start, which makes the home."""
    agent_model = load_blackbox("kernel.host_command.agent_model")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "gone"))
    asked = []
    for home in (None, tmp_path / "gone"):
        assert agent_model.agent_model_state(home, run=lambda *args, **kwargs: asked.append(args)) == agent_model.UNKNOWN
    assert not asked
