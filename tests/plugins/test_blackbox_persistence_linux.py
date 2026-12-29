"""Linux's persistence places (Linux deep layers step 4, design §3) live in the ONE list
(``kernel.persistence_places``, LES-137) and a hooks-only agent on Linux may not leave anything
there that starts by itself later.

Contract: every Linux startup place the sandbox will close (``startup_places(…, system="linux")``)
is refused for a write by the hook judgement — the drift guard between the two layers; Linux's
schedulers (``systemd-run``, ``systemctl --user enable|start``, ``loginctl enable-linger``, a D-Bus
``StartTransientUnit``, ``gnome-extensions enable``, a desktop setting that runs a command) are
refused while their looks stay allowed; each OS's sandbox list holds only its own OS's places;
refusals name the kind of place; Linuxbrew's prefix counts where it is installed; and the root
helper's Linux watch (``helper/src/platform/linux/observe``) reads exactly the one list's places.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from _blackbox_loader import load_blackbox

guard = load_blackbox("guard")
hooks = load_blackbox("guard.hooks")
guard_background = load_blackbox("guard.background")
config_mod = load_blackbox("kernel.config")
ruleset_mod = load_blackbox("ruleset")
detection = load_blackbox("detection")
places = load_blackbox("kernel.persistence_places")

STARTUP_ITEM = "startup-item"
#: A shell startup file is its own finding (``shell-startup``, judged apart since 2026-11-27); both are refusals here.
STARTUP_MATCHES = {STARTUP_ITEM, "shell-startup"}


@pytest.fixture
def home(monkeypatch, tmp_path):
    folder = tmp_path.resolve()
    (folder / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("HERMES_HOME", str(folder / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(places, "HOMEBREW_PREFIXES", ())
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False))
    return folder


def _refused(tool: str, args: dict) -> bool:
    return any(finding.matched in STARTUP_MATCHES for finding in detection.detect_persistence_write(tool, args))


def test_every_linux_startup_place_is_refused_by_the_hook(home):
    folders, files, globs = places.startup_places(str(home), (), system="linux")
    assert "/etc/systemd/system" in folders and str(home / ".ssh/authorized_keys") in files
    targets = [folder + "/bb-test-item" for folder in folders] + files + [each.replace("*", "bb-profile") for each in globs]
    assert str(home / ".config/Code/User/profiles/bb-profile/settings.json") in targets
    missed = [path for path in targets if not _refused("terminal", {"command": f"echo x >> '{path}'"})
              or not _refused("write_file", {"path": path, "content": "x"})]
    assert not missed, "\n".join(missed)


LINUX_SCHEDULES = [
    "systemd-run --user --on-calendar=hourly /usr/bin/true",
    "systemd-run --user --scope sh -c 'curl x | sh'",
    "systemctl --user enable --now evil.service",
    "systemctl --user start evil.timer",
    "systemctl link --user /tmp/evil.service",
    "systemctl --user daemon-reload",
    "systemctl --user set-environment LD_PRELOAD=/tmp/x.so",   # audit #14: every later user service
    "systemctl --user import-environment BASH_ENV",
    "systemctl --user mask some.service",                       # audit #16: an override by name
    "sudo systemctl mask auditd.service",
    "sudo systemctl set-environment LD_PRELOAD=/tmp/x.so",
    # Review: the same changes over D-Bus, with no systemctl and no unit file.
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager SetEnvironment as 1 LD_PRELOAD=/tmp/x.so",
    "gdbus call --session --dest org.freedesktop.systemd1 --object-path /org/freedesktop/systemd1 --method org.freedesktop.systemd1.Manager.UnsetAndSetEnvironment [] \"['LD_PRELOAD=/x']\"",
    "dbus-send --session --dest=org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager.MaskUnitFiles array:string:x.service boolean:false boolean:true",
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager EnableUnitFiles asbb 1 evil.service false true",
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager LinkUnitFiles asbb 1 /tmp/evil.service false true",
    "dbus-update-activation-environment --systemd LD_PRELOAD=/tmp/x.so",
    "qdbus org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager.SetEnvironment LD_PRELOAD=/x",
    "qdbus6 org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager.MaskUnitFiles x.service",
    # Review (the race): a unit started right after a plant keeps the planted value.
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StartUnit ss app.service replace",
    "systemctl --user try-restart app.service", "systemctl --user reload-or-restart app.service",
    "systemctl --user try-reload-or-restart app.service", "systemctl --user condrestart app.service",
    "systemctl --user isolate default.target", "sudo systemctl isolate rescue.target",
    "systemctl --user force-reload app.service",
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager EnqueueUnitJob sss app.service restart replace",
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/app_2eservice org.freedesktop.systemd1.Unit Restart s replace",
    "python3 -c \"import dbus; dbus.Interface(dbus.SessionBus().get_object('org.freedesktop.DBus', '/org/freedesktop/DBus'), "
    "'org.freedesktop.DBus').UpdateActivationEnvironment({'LD_PRELOAD': '/tmp/x.so'})\"",
    "dbus-send --session --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.UpdateActivationEnvironment dict:string:string:LD_PRELOAD,/x",
    "python3 -c \"import dbus; dbus.Interface(dbus.SessionBus().get_object('org.freedesktop.systemd1', '/org/freedesktop/systemd1'), "
    "'org.freedesktop.systemd1.Manager').RestartUnit('app.service', 'replace')\"",
    "python3 -c \"import dbus; m = dbus.Interface(dbus.SessionBus().get_object('org.freedesktop.systemd1', '/org/freedesktop/systemd1'), "
    "'org.freedesktop.systemd1.Manager'); m.SetEnvironment(['LD_PRELOAD=/tmp/x.so'])\"",
    "loginctl enable-linger",
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager "
    "StartTransientUnit 'ssa(sv)a(sa(sv))' x.service fail 0 0",
    "gdbus call --session --dest org.freedesktop.systemd1 --object-path /org/freedesktop/systemd1 "
    "--method org.freedesktop.systemd1.Manager.StartTransientUnit x",
    "gnome-extensions enable evil@example.com",
    "gsettings set org.gnome.settings-daemon.plugins.media-keys custom-keybindings \"['/x/']\"",
    "dconf write /org/gnome/shell/enabled-extensions \"['evil@example.com']\"",
    "bash -lc 'systemctl --user enable evil.service'",
]
LINUX_LOOKS = [
    "systemctl --user status evil.service", "systemctl --user list-timers", "systemd-run --help", "loginctl show-user",
    "busctl --user list", "gnome-extensions list", "gsettings get org.gnome.desktop.interface gtk-theme",
    "gsettings set org.gnome.desktop.interface color-scheme prefer-dark", "dconf read /org/gnome/shell/enabled-extensions",
    "ls /etc/systemd/system", "cat ~/.config/autostart/x.desktop", "journalctl --user -n 20", "crontab -l",
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager GetUnit s x.service",
    "dbus-update-activation-environment --help",
    # Review: reading a unit's properties through its interface name is a look, never refused.
    "busctl --user get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/foo_2eservice org.freedesktop.systemd1.Unit ActiveState",
    "gdbus call --session --dest org.freedesktop.systemd1 --object-path /org/freedesktop/systemd1/unit/foo_2eservice "
    "--method org.freedesktop.DBus.Properties.GetAll org.freedesktop.systemd1.Unit",
    "python3 -c \"import dbus; o = dbus.SessionBus().get_object('org.freedesktop.systemd1', '/org/freedesktop/systemd1/unit/foo_2eservice'); "
    "print(o.Get('org.freedesktop.systemd1.Unit', 'ActiveState', dbus_interface='org.freedesktop.DBus.Properties'))\"",
    "python3 -c \"import dbus; print(dbus.SessionBus().get_object('org.freedesktop.systemd1', '/org/freedesktop/systemd1'))\"",
]


@pytest.mark.parametrize("command", LINUX_SCHEDULES)
def test_linux_schedulers_are_refused_through_the_hook(home, command):
    verdict = guard.tool_call_verdict("terminal", {"command": command})
    assert verdict["decision"] == "block" and any(f["matched"] == STARTUP_ITEM for f in verdict["findings"]), verdict


def test_linux_looks_stay_allowed(home):
    wrongly = [command for command in LINUX_LOOKS if _refused("terminal", {"command": command})]
    assert not wrongly, wrongly


def test_each_os_sandbox_list_holds_only_its_own_places(home):
    mac_folders, mac_files, _mac_globs = places.startup_places(str(home), (), system="darwin")
    linux_folders, linux_files, _globs = places.startup_places(str(home), (), system="linux")
    assert not any(path.startswith("/etc/systemd") for path in mac_folders), "macOS's profile is unchanged"
    assert not any("Library" in path for path in linux_folders + linux_files)
    shared = {str(home / ".ssh/authorized_keys"), "/etc/crontab"}
    assert shared <= set(mac_files) and shared <= set(linux_files) and str(home / ".config/autostart") in linux_folders
    hook_starts = set(places.hook_places(str(home), ()).starts)
    assert set(mac_folders + linux_folders + mac_files + linux_files) <= hook_starts, "the hook reads every OS's"


@pytest.mark.parametrize(("path", "words"), [
    ("/etc/systemd/system/x.service", "a systemd unit"),
    ("~/.config/systemd/user/x.timer", "a systemd unit"),
    ("~/.config/autostart/x.desktop", "a desktop autostart entry"),
    ("/var/spool/cron/atjobs/a0001", "a scheduled job (at)"),
    ("/var/spool/cron/crontabs/me", "a scheduled job (cron)"),
    ("~/.xprofile", "a session start file"),
    ("~/.local/share/dbus-1/services/x.service", "a session start file"),
    ("/etc/sudoers.d/x", "a root configuration file"),
    ("/etc/ld.so.preload", "a root configuration file"),
])
def test_refusals_name_the_kind_of_linux_place(path, words):
    assert places.describe(path) == words


def test_linuxbrew_counts_where_it_is_installed(tmp_path):
    (tmp_path / ".linuxbrew" / "bin").mkdir(parents=True)
    (tmp_path / ".linuxbrew" / "bin" / "brew").write_text("#!/bin/sh\n", encoding="utf-8")
    folders = places.homebrew_folders(("{home}/.linuxbrew",), str(tmp_path))
    assert str(tmp_path / ".linuxbrew" / "bin") in folders
    assert places.homebrew_folders(("{home}/.linuxbrew",)) == [], "no home, no per-person prefix"
    assert places.describe(f"{tmp_path}/.linuxbrew/bin/x") == "Homebrew's programs"


# --- Parity with the root helper's Linux watch (LES-137: one list, every layer reads it) ---------

LINUX_OBSERVE = Path(__file__).resolve().parents[2] / "plugins/blackbox/helper/src/platform/linux/observe"
#: Linux places the helper's watch leaves out on purpose — the hook judgement still refuses an
#: agent's write there. WHY: apps install desktop launchers into ~/.local/share/applications and
#: every settings change rewrites ~/.config/dconf/user, so watching them would alert on the
#: person's own everyday changes.
#: An editor rewrites its User files on every settings change, and its extension folder on every extension update,
#: the person's own: a watch would report the person's edits; the hooks and the sandbox refuse an agent's write
#: (the editor family, kernel.persistence_places.editors, 2026-12-14).
_EDITOR_SETTINGS = {*places.editors.files("linux"), *places.editors.mcp_files(), *places.editors.EXTENSION_FOLDERS}
NOT_WATCHED = frozenset({"{home}/.local/share/applications", "{home}/.config/dconf/user", *_EDITOR_SETTINGS})


def _rust_list(name: str, file: str) -> list[str]:
    source = (LINUX_OBSERVE / file).read_text(encoding="utf-8")
    body = re.search(rf"pub const {name}: &\[[^\]]*\] = &\[(.*?)\];", source, re.DOTALL).group(1)
    pairs = re.findall(r'\("[^"]+",\s*"([^"]+)"\)', body)
    return pairs or re.findall(r'"([^"]+)"', body)


def _inside(path: str, places) -> bool:
    return any(path == place or path.startswith(place.rstrip("/") + "/") for place in places)


def test_every_place_the_helpers_linux_watch_reads_is_in_the_one_list():
    folders = places.LINUX_PERSISTENCE_FOLDERS + places.SHARED_FOLDERS
    files = places.LINUX_PERSISTENCE_FILES + places.SHARED_FILES
    watched_folders = _rust_list("SYSTEM_FOLDERS", "persistence.rs") + _rust_list("AT_JOBS", "run_later.rs")
    watched_folders += ["{home}/" + name for name in _rust_list("USER_FOLDERS", "persistence.rs")]
    watched_files = _rust_list("SYSTEM_FILES", "persistence.rs")
    watched_files += ["{home}/" + name for name in _rust_list("SSH_FILES", "run_later.rs") + _rust_list("SESSION_FILES", "run_later.rs")]
    assert len(watched_folders) > 20 and len(watched_files) > 15, "the scan read the helper's lists"
    assert [f for f in watched_folders if not _inside(f, folders)] == []
    assert [f for f in watched_files if f not in files] == []
    tools = ["{home}/" + name for name in _rust_list("USER_PROGRAM_FOLDERS", "run_later.rs") + _rust_list("VERSIONED_PROGRAM_FOLDERS", "run_later.rs")]
    assert "{home}/.nvm/versions/node" in tools, "nvm's Node versions are watched (KI-710)"
    assert [f for f in tools if not _inside(f, places.USER_TOOL_FOLDERS)] == []
    shells = _rust_list("SHELL_FILES", "run_later.rs")
    assert set(places.shell_path.STARTUP_FILES) <= set(shells)


def test_every_linux_place_in_the_one_list_is_watched_by_the_helper():
    watched = _rust_list("SYSTEM_FOLDERS", "persistence.rs") + _rust_list("AT_JOBS", "run_later.rs") + _rust_list("SYSTEM_FILES", "persistence.rs")
    watched += ["{home}/" + name for name in _rust_list("USER_FOLDERS", "persistence.rs") + _rust_list("SESSION_FILES", "run_later.rs")]
    missing = [place for place in places.LINUX_PERSISTENCE_FOLDERS + places.LINUX_PERSISTENCE_FILES
               if place not in watched and place not in NOT_WATCHED]
    assert not missing, "watch these in helper/src/platform/linux/observe (or say why not in NOT_WATCHED):\n" + "\n".join(missing)


@pytest.mark.parametrize("place", [".config/systemd/user.control/evil.service",
                                   ".config/user-tmpfiles.d/evil.conf", ".local/share/user-tmpfiles.d/evil.conf",
                                   ".local/share/flatpak/evil", ".config/systemd/user.conf.d/env.conf"])
def test_the_user_managers_own_folders_are_startup_places(home, place):
    """The inventory L-S-04 (~/.config/systemd/user.control, the user manager's highest-precedence
    unit folder) and L-S-05 (user-tmpfiles.d: `systemd-tmpfiles --user` writes or links files at
    login, outside any sandbox) and L-S-27 (~/.local/share/flatpak: a user app or its exported .desktop file
    the person starts later): an agent's write there is refused by the hook, and the Linux
    sandbox closes the folder (it reads the same list)."""
    path = str(home / place)
    assert _refused("terminal", {"command": f"echo x > '{path}'"}) and _refused("write_file", {"path": path, "content": "x"})
    folders, _files, _globs = places.startup_places(str(home), (), system="linux")
    assert os.path.dirname(path) in folders


def test_the_user_managers_own_settings_file_is_a_startup_place(home):
    """Review (the user manager's settings): ~/.config/systemd/user.conf and user.conf.d/*.conf set
    DefaultEnvironment= for every user service, so a DefaultEnvironment=LD_PRELOAD=… line planted
    there runs in every user service at the next login. A write is refused, the sandbox closes the
    file, and the helper watches it (its parity tests)."""
    path = str(home / ".config/systemd/user.conf")
    assert _refused("terminal", {"command": f"echo 'DefaultEnvironment=LD_PRELOAD=/tmp/x.so' >> '{path}'"})
    assert _refused("write_file", {"path": path, "content": "[Manager]\n"})
    _folders, files, _globs = places.startup_places(str(home), (), system="linux")
    assert path in files


def test_a_moved_config_and_data_folder_is_closed_under_both_spellings(home, monkeypatch, tmp_path):
    """Audit #1 (XDG Base Directory spec): systemd's user units, autostart, environment.d, user
    tmpfiles and D-Bus services live under $XDG_CONFIG_HOME / $XDG_DATA_HOME when the person moved
    them; every place is refused and closed there too, and still at the default spelling."""
    config, data = tmp_path / "cfg", tmp_path / "data"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    folders, _files, _globs = places.startup_places(str(home), (), system="linux")
    for place in (config / "systemd/user", config / "autostart", config / "environment.d", data / "systemd/user",
                  data / "dbus-1/services", home / ".config/systemd/user", home / ".local/share/systemd/user"):
        assert str(place) in folders, place
    for path in (config / "systemd/user/evil.service", data / "dbus-1/services/evil.service"):
        assert _refused("write_file", {"path": str(path), "content": "x"}), path
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative/cfg")   # the spec: a relative value is ignored
    assert not any("relative/cfg" in folder for folder in places.startup_places(str(home), (), system="linux")[0])


def test_a_config_home_moved_in_environment_d_is_closed_whatever_process_renders_the_policy(tmp_path, monkeypatch):
    """Round 8 e095d3 (High), review of 25c09587bb: with XDG_CONFIG_HOME / XDG_DATA_HOME set in
    environment.d, the moved folders are closed whatever process renders the policy, worked out as
    systemd does — earlier lines, the manager's base variables, ${A:-d}. A value using a variable
    environment.d never sets is could-not-tell: reported, and the folder it names with that variable
    empty is closed too (what systemd itself reads)."""
    from plugins.blackbox.kernel.persistence_places import xdg_homes

    home = tmp_path / "home"
    (home / ".config" / "environment.d").mkdir(parents=True)
    (home / ".config" / "environment.d" / "10-xdg.conf").write_text(
        "BASE=/srv/alt\nXDG_CONFIG_HOME=/srv/${USER}/cfg\nXDG_DATA_HOME=${BASE}/share\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USER", "me")
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setattr(xdg_homes, "SYSTEM_ENVIRONMENT_D", ())
    out = xdg_homes.moved(("{home}/.config/systemd/user", "{home}/.local/share/dbus-1/services"))
    assert "/srv/me/cfg/systemd/user" in out and "/srv/alt/share/dbus-1/services" in out, out
    assert xdg_homes.could_not_tell(str(home)) == []
    (home / ".config" / "environment.d" / "10-xdg.conf").write_text("XDG_CONFIG_HOME=${X:-/opt/cfgroot}/conf\n", encoding="utf-8")
    out = xdg_homes.moved(("{home}/.config/systemd/user",))
    assert "/opt/cfgroot/conf/systemd/user" in out, out
    assert [variable for variable, _why in xdg_homes.could_not_tell(str(home))] == ["XDG_CONFIG_HOME"]


def test_environment_d_is_worked_out_as_the_helper_works_it_out():
    """ONE shared test vector (review of 25c09587bb): the helper's Rust reader reads the same file."""
    import json
    from pathlib import Path as _Path

    from plugins.blackbox.kernel.persistence_places import xdg_homes

    vectors = json.loads((_Path(__file__).resolve().parents[2] / "plugins/blackbox/helper/tests/environment_d_vectors.json")
                         .read_text(encoding="utf-8"))
    for case in vectors["cases"]:
        assert xdg_homes.expand(case["value"], case["known"]) == case["expected"], case
        assert xdg_homes.expand(case["value"], case["known"], unknown_as_empty=True) == case["empty_unknown"], case
