"""Blackbox never writes over settings it could not read whole, or that changed since it read them (``kernel.yaml_files``).

2026-12-27, one upgrade of three from 1.9.2 on Linux: the installer opened ``~/.hermes/config.yaml`` for writing, which
empties it, and in that moment the running dashboard's entry watch read "Blackbox's entry is gone". It wrote a file holding
that entry alone: Block became Audit, and the protected folders, the folder rules and Hermes's own settings were lost. An
empty file is one somebody is writing (or already a loss): it is never proof that an entry was taken out.

Contracts, for every one of Blackbox's own writers of a Hermes ``config.yaml``:

* a file that is there and holds no settings (empty, comments only, half written) is left exactly as it is;
* a file that changed between the read and the write is left as the other program wrote it, and the next try adds to that;
* the write is a rename that keeps the file's permission bits and a link to it.
"""

from __future__ import annotations

import os
import stat

import pytest

from _blackbox_loader import load_blackbox

attach = load_blackbox("attach")
command = load_blackbox("chat.command")
constants = load_blackbox("kernel.constants")
entry_watch = load_blackbox("attach.entry_watch")
hermes_homes = load_blackbox("attach.hermes_homes")
openclaw_bridge = load_blackbox("attach.openclaw_bridge")
plugin_copy = load_blackbox("attach.plugin_copy")
settings = load_blackbox("kernel.settings")
yaml_files = load_blackbox("kernel.yaml_files")

SETTINGS = """\
# mine
model: mine
plugins:
  enabled: [other, blackbox]
  entries:
    blackbox:
      mode: block
      protected_paths: [~/Private/**]
"""
WITHOUT_THE_ENTRY = SETTINGS.replace("[other, blackbox]", "[other]")
#: What a reader meets while another program writes the file in place.
UNFINISHED = {"empty": "", "blank lines": "\n\n", "its first comments": "# mine\n# more\n", "half a file": SETTINGS[:-12] + "[~/Pri"}


@pytest.fixture
def home(tmp_path, monkeypatch):
    found = tmp_path / ".hermes"
    found.mkdir()
    for name, value in (("HOME", tmp_path), ("HERMES_HOME", found), ("BLACKBOX_HOME", tmp_path / "bb")):
        monkeypatch.setenv(name, str(value))
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    source = tmp_path / "source"   # a two-file stand-in: copying the real plugin takes seconds a test
    source.mkdir()
    (source / "__init__.py").write_text("# Blackbox\n", encoding="utf-8")
    monkeypatch.setattr(plugin_copy, "_plugin_source_dir", lambda: source)
    entry_watch.WATCH.reset()
    (found / "config.yaml").write_text(SETTINGS, encoding="utf-8")
    entry_watch.WATCH.look([("hermes", str(found))])   # on record as protected
    return found


def _look(home):
    return entry_watch.WATCH.look([("hermes", str(home))])


WRITERS = {
    "the watch": _look,
    "an attach": lambda home: hermes_homes.attach_hermes(home),
    "a detach": lambda home: hermes_homes.detach_hermes(home, remove_command=True),
    "the dashboard's save": lambda home: settings._persist({"mode": "block"}),
    "the chat's own profile": lambda home: command._ensure_blackbox_context_cap(home),
}


@pytest.mark.parametrize("written", UNFINISHED.values(), ids=UNFINISHED)
@pytest.mark.parametrize("write", WRITERS.values(), ids=WRITERS)
def test_a_file_that_holds_no_settings_is_left_as_it_is(home, write, written):
    config = home / "config.yaml"
    config.write_text(written, encoding="utf-8")
    write(home)
    assert config.read_text(encoding="utf-8") == written
    config.write_text(SETTINGS, encoding="utf-8")   # the other program is done: nothing of it is lost
    assert not _look(home) and config.read_text(encoding="utf-8") == SETTINGS


def _written_meanwhile(monkeypatch, config, text):
    """Another program puts *text* in place after Blackbox read the file and before it writes."""
    real, written = yaml_files.load_for_edit, []

    def load(path):
        data = real(path)
        if path == config and not written:
            written.append(config.write_text(text, encoding="utf-8"))
        return data
    monkeypatch.setattr(yaml_files, "load_for_edit", load)


@pytest.mark.parametrize("write", [WRITERS["an attach"], WRITERS["the dashboard's save"], WRITERS["the chat's own profile"]],
                         ids=["an attach", "the dashboard's save", "the chat's own profile"])
@pytest.mark.parametrize("before", [WITHOUT_THE_ENTRY, None], ids=["changed", "created"])
def test_what_another_program_wrote_after_the_read_is_kept(home, monkeypatch, write, before):
    config = home / "config.yaml"
    config.unlink() if before is None else config.write_text(before, encoding="utf-8")
    theirs = WITHOUT_THE_ENTRY.replace("model: mine", "model: theirs")
    _written_meanwhile(monkeypatch, config, theirs)
    write(home)
    kept = yaml_files.load_yaml(config)
    assert kept["model"] == "theirs" and kept["plugins"]["entries"]["blackbox"]["protected_paths"] == ["~/Private/**"]
    assert "other" in kept["plugins"]["enabled"]


def test_the_watch_puts_only_its_entry_back_and_after_the_other_program_is_done(home, monkeypatch):
    config = home / "config.yaml"
    config.write_text(WITHOUT_THE_ENTRY, encoding="utf-8")
    _look(home)
    kept = yaml_files.load_yaml(config)
    assert kept == yaml_files.load_yaml(config) and "blackbox" in kept["plugins"]["enabled"]
    assert (kept["model"], kept["plugins"]["entries"]["blackbox"]["mode"]) == ("mine", "block")


def test_an_upgrade_that_empties_the_file_while_the_watch_looks_loses_nothing(home):
    """The upgrade itself: the installer's open file is empty, the watch looks (twice a second), the installer writes on."""
    config = home / "config.yaml"
    with open(config, "w", encoding="utf-8") as installer:
        for _ in range(3):
            assert not _look(home)
        installer.write(SETTINGS)
    _look(home)
    assert config.read_text(encoding="utf-8") == SETTINGS


def test_settings_half_written_that_read_as_whole_are_waited_for(home, monkeypatch):
    """The first lines of a file are a whole mapping without Blackbox's entry: a writer at work, not an entry taken out."""
    config, still = home / "config.yaml", load_blackbox("kernel.bounded_files.person_files")
    with open(config, "w", encoding="utf-8") as installer:
        installer.write("model: mine\n")
        installer.flush()

        def goes_on(_seconds):
            if not installer.closed:
                installer.write(SETTINGS.partition("model: mine\n")[2])
                installer.close()
        monkeypatch.setattr(still.time, "sleep", goes_on)
        _look(home)
    assert config.read_text(encoding="utf-8") == SETTINGS.removeprefix("# mine\n")


@pytest.mark.skipif(os.name != "posix", reason="permission bits and links as POSIX has them")
def test_a_write_keeps_the_permission_bits_and_the_link(home, tmp_path):
    config, real = home / "config.yaml", tmp_path / "dotfiles.yaml"
    real.write_text(WITHOUT_THE_ENTRY, encoding="utf-8")
    real.chmod(0o600)
    config.unlink()
    config.symlink_to(real)
    assert hermes_homes.attach_hermes(home)["ok"]
    assert config.is_symlink() and "blackbox" in yaml_files.load_yaml(real)["plugins"]["enabled"]
    assert stat.S_IMODE(real.stat().st_mode) == 0o600


def test_openclaws_settings_changed_after_the_read_are_kept(tmp_path, home, monkeypatch):
    workspace = tmp_path / ".openclaw"
    workspace.mkdir()
    config = workspace / "openclaw.json"
    config.write_text('{"mine": 1, "plugins": {}}', encoding="utf-8")
    monkeypatch.setattr(openclaw_bridge, "_openclaw_load_paths_entry", lambda: str(tmp_path))
    real = openclaw_bridge._merge_openclaw

    def merge(*args):
        config.write_text('{"mine": 2, "plugins": {}}', encoding="utf-8")
        return real(*args)
    monkeypatch.setattr(openclaw_bridge, "_merge_openclaw", merge)
    assert not attach.attach_openclaw(workspace)["ok"]
    assert config.read_text(encoding="utf-8") == '{"mine": 2, "plugins": {}}'


def test_an_attach_keeps_what_the_person_set_in_openclaw_and_never_replaces_it_with_a_guess():
    entry = load_blackbox("attach.openclaw_discovery").kept_entry
    now = {"enabled": True, "config": {"mode": "block", "osvLookup": False, "retired": 1}}
    wanted = {"enabled": True, "config": {"mode": "audit", "report": False}}
    assert entry(now, wanted, guessed=False)["config"] == {"mode": "audit", "report": False, "osvLookup": False}
    assert entry(now, wanted, guessed=True)["config"] == now["config"]
    assert entry(None, wanted, guessed=True) == wanted


def test_a_shell_start_file_being_written_or_with_its_end_marker_gone_loses_nothing_of_the_persons(tmp_path, home, monkeypatch):
    shell_path = load_blackbox("kernel.shell_path")
    rc, folder = tmp_path / ".zshrc", tmp_path / "bb" / "agent-bin"
    rc.write_bytes(b"export A=1\n# caf\xe9\n")   # not UTF-8: kept byte for byte
    shell_path.add(folder, tmp_path)
    assert rc.read_bytes().startswith(b"export A=1\n# caf\xe9\n") and shell_path.BEGIN.encode() in rc.read_bytes()
    broken = rc.read_text(encoding="utf-8", errors="surrogateescape").replace(shell_path.END, "") + "export MINE=2\n"
    assert "export MINE=2\n" in shell_path.without_block(broken) and shell_path.FUNCTION not in shell_path.without_block(broken)
    real = shell_path._read

    def emptied(path):   # an editor empties the file, is read, and then writes it
        text = real(path)
        if path == rc and text == "":
            rc.write_text("export MINE=3\n", encoding="utf-8")
        return text
    rc.write_text("", encoding="utf-8")
    monkeypatch.setattr(shell_path, "_read", emptied)
    shell_path.add(folder, tmp_path)
    assert rc.read_text(encoding="utf-8").startswith("export MINE=3\n")


def test_an_agents_hook_settings_changed_after_the_read_are_kept(tmp_path, monkeypatch):
    config_edit, hosts = load_blackbox("agent_hooks.protect.config_edit"), load_blackbox("kernel.agent_hosts")
    host = hosts.BY_ID["claude-code"]
    path = host.config_path(tmp_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")
    real = config_edit._read

    def read(found):
        answer = real(found)
        path.write_text('{"theirs": 1}', encoding="utf-8")
        return answer
    monkeypatch.setattr(config_edit, "_read", read)
    assert not config_edit.install(host, tmp_path, {"PreToolUse": "x agent-hooks/runner.py"}).ok
    assert path.read_text(encoding="utf-8") == '{"theirs": 1}'
