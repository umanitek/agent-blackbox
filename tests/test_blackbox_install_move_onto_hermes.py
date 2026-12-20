"""Blackbox installed first, Hermes Desktop installed after: the one-liner moves Blackbox onto it.

Found 2026-11-03 on a Mac: after the standalone one-liner (Blackbox with its own Hermes, an Agent
Blackbox checkout behind ~/.local/bin/hermes) the user installed Hermes Desktop, which put its own
Hermes in ~/.hermes/hermes-agent. Two Hermes programs then shared one ~/.hermes: the hermes command
ran ours (0.22.2 fork), the app ran Hermes Desktop's (0.22.7). Re-running the one-liner saw only "our
Hermes" and updated the fork. Now it moves Blackbox onto Hermes Desktop's Hermes: the node (identity, keys,
graph) moves to where `hermes blackbox setup` keeps it, the hermes command runs Hermes Desktop's Hermes,
Blackbox is installed and set up there, and only after that succeeds is our checkout retired with
its environment record. Also KI-467: a fresh clone at a path whose checkout is gone inherited that
checkout's environment record and Hermes refused to start; the stale record is now removed.

The real functions run under macOS bash 3.2 with fakes for Hermes, the service helpers, lsof and ps.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[1] / "scripts" / "blackbox-install.sh"
TEXT = INSTALL_SH.read_text(encoding="utf-8")
FUNCTIONS = ("install_into_existing_hermes", "hermes_install_key", "drop_stale_hermes_install_record",
             "other_hermes_in_home", "our_installed_hermes_dir", "stop_blackbox_dashboard",
             "retire_services_pointing_into", "move_onto_existing_hermes")


def _body(name: str) -> str:
    match = re.search(rf"^{re.escape(name)}\(\)\s*\{{\s*\n(?P<body>.*?)^\}}", TEXT, re.MULTILINE | re.DOTALL)
    assert match is not None, f"{name}() not found"
    return match["body"]


def _hermes(path: Path, *, install_dir: Path, calls: Path, setup_ok: bool = True) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"""#!/bin/sh
if [ "$1" = --version ]; then echo "Hermes Agent v0.22.7"; echo "Install directory: {install_dir}"; exit 0; fi
echo "{path.parent.parent.parent.name}: $*" >> {shlex.quote(str(calls))}
if [ "$1 $2" = "blackbox setup" ]; then exit {0 if setup_ok else 1}; fi
exit 0
""", encoding="utf-8")
    path.chmod(0o755)
    return path


@pytest.fixture()
def mac(tmp_path):
    """Blackbox installed first (our checkout + node), Hermes Desktop installed after."""
    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    ours = home / "agent-blackbox"
    desktop = hermes_home / "hermes-agent"
    calls = tmp_path / "calls"
    (ours / "plugins" / "blackbox").mkdir(parents=True)
    (ours / "plugins" / "blackbox" / "plugin.yaml").write_text("name: blackbox\n", encoding="utf-8")
    (ours / ".dkg").mkdir()
    (ours / ".dkg" / "wallets.key").write_text("node key", encoding="utf-8")
    _hermes(ours / ".hermes" / "bin" / "hermes", install_dir=ours, calls=calls)
    (desktop / "hermes_cli").mkdir(parents=True)
    _hermes(desktop / ".hermes" / "bin" / "hermes", install_dir=desktop, calls=calls)
    (hermes_home / "plugins" / "blackbox").mkdir(parents=True)               # the copy attach placed
    key = hashlib.sha256(str(ours.resolve()).encode()).hexdigest()[:16]
    (hermes_home / "installs" / key).mkdir(parents=True)                     # our checkout's record
    (home / ".local" / "bin").mkdir(parents=True)
    launcher = home / ".local" / "bin" / "hermes"
    launcher.write_text(f'#!/bin/sh\nexec {ours}/.hermes/bin/hermes "$@"\n', encoding="utf-8")
    launcher.chmod(0o755)
    return {"home": home, "hermes_home": hermes_home, "ours": ours, "desktop": desktop, "calls": calls,
            "launcher": launcher, "record": hermes_home / "installs" / key, "tmp": tmp_path}


def _run(mac: dict, call: str, *, extra: str = "") -> subprocess.CompletedProcess:
    fake_bin = mac["tmp"] / "fakebin"
    fake_bin.mkdir(exist_ok=True)
    # launchctl/systemctl fail as they do for a service that is not loaded (bootout exits 3):
    # the move runs under set -e and must not stop on that (live 2026-11-04)
    for tool, status in (("lsof", 0), ("ps", 0), ("launchctl", 3), ("systemctl", 1)):
        if not (fake_bin / tool).exists():
            (fake_bin / tool).write_text(f"#!/bin/sh\nexit {status}\n", encoding="utf-8")
            (fake_bin / tool).chmod(0o755)
    functions = functions_with_callees(TEXT, FUNCTIONS, provided={"ok", "warn", "step", "err", "heading",
                                                                  "blackbox_dashboard_supervisor", "blackbox_dkg_control"})
    script = f"""set -euo pipefail
ok() {{ echo "OK $*"; }}; warn() {{ echo "WARN $*"; }}; step() {{ echo "STEP $*"; }}
err() {{ echo "ERR $*"; }}; heading() {{ echo "== $*"; }}
blackbox_dashboard_supervisor() {{ :; }}
blackbox_dkg_control() {{ echo "dkg-control $*" >> {shlex.quote(str(mac['calls']))}; }}
{functions}
HOME={shlex.quote(str(mac['home']))}
HERMES_HOME={shlex.quote(str(mac['hermes_home']))}
PATH={shlex.quote(str(fake_bin))}:/usr/bin:/bin
BLACKBOX_DKG_STORE_BACKEND=auto
SKIP_DKG=false
BLACKBOX_LAUNCHD_LABELS="ai.umanitek.blackbox-dkg ai.umanitek.blackbox-dashboard"
BLACKBOX_SERVICE_NAMES="blackbox-dkg blackbox-dashboard"
BLACKBOX_SYSTEMD_DIR={shlex.quote(str(mac['tmp'] / 'etc-systemd'))}
{extra}
{call}
"""
    run = mac["tmp"] / "run.sh"
    run.write_text(script, encoding="utf-8")
    return subprocess.run(["/bin/bash", str(run)], capture_output=True, text=True, check=False)


def _calls(mac: dict) -> list[str]:
    return mac["calls"].read_text(encoding="utf-8").splitlines() if mac["calls"].exists() else []


def test_the_install_key_is_hermess_own(mac):
    """pm/environments.py install_key: sha256 of the resolved checkout path, first 16 hex."""
    result = _run(mac, f"hermes_install_key {shlex.quote(str(mac['ours']))}")
    assert result.stdout.strip() == mac["record"].name


def test_desktops_hermes_and_ours_are_both_found(mac):
    assert _run(mac, "other_hermes_in_home").stdout.strip() == str(mac["desktop"] / ".hermes" / "bin" / "hermes")
    assert _run(mac, "our_installed_hermes_dir").stdout.strip() == str(mac["ours"])
    assert _run(mac, "other_hermes_in_home", extra="BLACKBOX_USE_EXISTING_HERMES=0").returncode != 0


def test_blackbox_moves_onto_desktops_hermes_and_the_old_one_is_retired(mac):
    desktop_bin = mac["desktop"] / ".hermes" / "bin" / "hermes"
    result = _run(mac, f"move_onto_existing_hermes {shlex.quote(str(desktop_bin))} {shlex.quote(str(mac['ours']))}")
    assert result.returncode == 0, result.stdout + result.stderr
    node = mac["hermes_home"] / "blackbox" / "node" / ".dkg"
    assert (node / "wallets.key").read_text(encoding="utf-8") == "node key"          # same node, same keys
    assert mac["launcher"].read_text(encoding="utf-8") == f'#!/bin/sh\nexec "{desktop_bin}" "$@"\n'
    assert _calls(mac)[0] == "dkg-control stop"                                     # stopped before the move
    assert [c for c in _calls(mac) if c.startswith("hermes-agent:")] == [
        "hermes-agent: plugins list", "hermes-agent: plugins install blackbox --yes-deps --enable",
        "hermes-agent: blackbox setup"]
    assert not mac["ours"].exists() and not mac["record"].exists()                   # retired after success
    assert "there is one Hermes again" in result.stdout


def test_a_failed_setup_keeps_the_old_hermes(mac):
    desktop_bin = _hermes(mac["desktop"] / ".hermes" / "bin" / "hermes", install_dir=mac["desktop"],
                          calls=mac["calls"], setup_ok=False)
    result = _run(mac, f"move_onto_existing_hermes {shlex.quote(str(desktop_bin))} {shlex.quote(str(mac['ours']))}")
    assert result.returncode == 1
    assert mac["ours"].exists() and mac["record"].exists()
    assert "is kept at" in result.stdout


def test_a_fresh_clone_drops_the_record_a_gone_checkout_left_ki467(mac):
    extra = f"REPO_DIR={shlex.quote(str(mac['ours']))}"
    _run(mac, "drop_stale_hermes_install_record", extra=extra)                      # an update: kept
    assert mac["record"].exists()
    result = _run(mac, "drop_stale_hermes_install_record", extra=extra + "\nBLACKBOX_FRESH_CLONE=true")
    assert result.returncode == 0 and not mac["record"].exists()


def test_only_a_blackbox_dashboard_on_the_port_is_stopped(mac, tmp_path):
    fake_bin = mac["tmp"] / "fakebin"
    fake_bin.mkdir(exist_ok=True)
    killed = tmp_path / "killed"
    _run(mac, ":")                                   # writes the default fakes first
    (fake_bin / "lsof").write_text("#!/bin/sh\necho 101\necho 202\n", encoding="utf-8")
    (fake_bin / "ps").write_text('#!/bin/sh\ncase "$4" in 101) echo "/x/python3 -I -c ... blackbox dashboard";; '
                                 '*) echo "/usr/bin/other-server --port 9700";; esac\n', encoding="utf-8")
    result = _run(mac, "stop_blackbox_dashboard",
                  extra=f'kill() {{ echo "$*" >> {shlex.quote(str(killed))}; }}')
    assert result.returncode == 0, result.stderr
    assert killed.read_text(encoding="utf-8").split() == ["-TERM", "101"]


def test_the_two_hermes_case_is_checked_before_anything_is_installed():
    main = _body("main")
    move = main.index('move_onto_existing_hermes "$existing_hermes" "$ours_dir"')
    assert main.index("existing_foreign_hermes") < move < main.index("install_record_begin")
    assert main.index("resolve_repo") < main.index("drop_stale_hermes_install_record") < main.index("install_python_env")


def test_the_windows_hand_over_carries_the_node_across_and_retires_the_checkout():
    """Windows publishes no hermes command of its own, so a later Hermes Desktop's is the one found
    and the existing hand-over runs; it now moves the node and retires the checkout too (LES-029)."""
    ps1 = INSTALL_SH.with_suffix(".ps1").read_text(encoding="utf-8")
    hand_over = ps1[ps1.index("function Install-IntoExistingHermes"):ps1.index("function Main {")]
    assert 'Move-Item -Path $DkgHome -Destination $nodeHome' in hand_over
    assert hand_over.index("Move-Item -Path $DkgHome") < hand_over.index("& $Hermes plugins")
    # the old scheduled tasks start the node from the old folder: removed, not only stopped
    assert hand_over.index("& schtasks /Delete /TN $task /F") < hand_over.index("& $Hermes plugins")
    assert "if ($setupExit -eq 0) {" in hand_over and "Remove-Item $ourCheckout -Recurse -Force" in hand_over
    shipped = INSTALL_SH.parents[1] / "plugins" / "blackbox" / "setup" / "blackbox-install.ps1"
    assert shipped.read_bytes() == INSTALL_SH.with_suffix(".ps1").read_bytes()


def test_a_move_that_stopped_half_way_finishes_as_a_move(mac):
    """Live 2026-11-04: the first move's setup rolled back (the 90 s node wait, KI-457) after the
    hermes command already ran Hermes Desktop's Hermes and the node had moved; a re-run must still retire
    our checkout (that it is found again: test_blackbox_install_development_clone.py). The move itself
    tolerates what is already done: node moved, launcher already switched."""
    desktop_bin = mac["desktop"] / ".hermes" / "bin" / "hermes"
    node = mac["hermes_home"] / "blackbox" / "node" / ".dkg"
    node.parent.mkdir(parents=True)
    (mac["ours"] / ".dkg").rename(node)
    (mac["ours"] / ".dkg").mkdir()
    (mac["ours"] / ".dkg" / "launchd-errors.log").write_text("old service log", encoding="utf-8")
    mac["launcher"].write_text(f'#!/bin/sh\nexec "{desktop_bin}" "$@"\n', encoding="utf-8")
    result = _run(mac, f"move_onto_existing_hermes {shlex.quote(str(desktop_bin))} {shlex.quote(str(mac['ours']))}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (node / "wallets.key").read_text(encoding="utf-8") == "node key"
    assert not mac["ours"].exists()


def test_the_retired_blackboxs_services_go_with_it(mac):
    """Live 2026-11-04: the old node LaunchAgent still started `dkg` with DKG_HOME in our checkout,
    so the setup's start "through the service" ran an empty home ("No config found") and the move
    rolled back after 300 s. The move removes service files naming our folder, and only those."""
    agents = mac["home"] / "Library" / "LaunchAgents"
    agents.mkdir(parents=True)
    old_node = agents / "ai.umanitek.blackbox-dkg.plist"
    old_node.write_text(f"<string>{mac['ours']}/.dkg</string>", encoding="utf-8")
    elsewhere = agents / "ai.umanitek.blackbox-dashboard.plist"
    elsewhere.write_text(f"<string>{mac['hermes_home']}/blackbox</string>", encoding="utf-8")
    desktop_bin = mac["desktop"] / ".hermes" / "bin" / "hermes"
    result = _run(mac, f"move_onto_existing_hermes {shlex.quote(str(desktop_bin))} {shlex.quote(str(mac['ours']))}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert not old_node.exists()
    assert elsewhere.exists()
    move = _body("move_onto_existing_hermes")
    assert move.index('retire_services_pointing_into "$ours"') < move.index('install_into_existing_hermes "$other" return')


# ── The old checkout is never deleted ───────────────────────────────────────────────────────────

def _move(mac: dict, *, extra: str = "") -> subprocess.CompletedProcess:
    desktop_bin = mac["desktop"] / ".hermes" / "bin" / "hermes"
    return _run(mac, f"move_onto_existing_hermes {shlex.quote(str(desktop_bin))} {shlex.quote(str(mac['ours']))}", extra=extra)


def _aside(mac: dict) -> Path:
    return mac["home"] / "agent-blackbox.before-blackbox-moved"


def test_the_old_checkout_is_moved_aside_whole_and_the_person_is_told(mac):
    """Whatever is in it, also what git ignores: an .env, data, a repository inside it."""
    ours = mac["ours"]
    (ours / ".env").write_text("MINE=1\n", encoding="utf-8")
    (ours / "data" / "nested" / ".git").mkdir(parents=True)
    before = {str(p.relative_to(ours)) for p in ours.rglob("*") if ".dkg" not in p.parts}

    result = _move(mac)

    kept = _aside(mac)
    assert result.returncode == 0 and not ours.exists(), result.stdout + result.stderr
    assert {str(p.relative_to(kept)) for p in kept.rglob("*")} == before
    assert (kept / ".env").read_text(encoding="utf-8") == "MINE=1\n"
    assert f"is kept: {kept}" in result.stdout and re.search(r"Its size: [0-9.,]+ ?[KMGB]+", result.stdout), "where it is, and its size"
    assert f"rm -rf {kept}" in result.stdout, "how to delete it"


def test_an_earlier_folder_set_aside_is_never_touched(mac):
    _aside(mac).mkdir()
    (_aside(mac) / "mine").write_text("mine\n", encoding="utf-8")
    assert _move(mac).returncode == 0
    assert [p.name for p in _aside(mac).iterdir()] == ["mine"]
    assert (mac["home"] / "agent-blackbox.before-blackbox-moved.2" / "plugins").is_dir()


def test_two_nodes_are_both_kept_and_it_is_said_loudly(mac):
    """Blackbox already has a node in its new place: the old one's keys stay in the folder set aside."""
    node = mac["hermes_home"] / "blackbox" / "node" / ".dkg"
    node.mkdir(parents=True)
    (node / "wallets.key").write_text("the newer node's key", encoding="utf-8")
    result = _move(mac)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (node / "wallets.key").read_text(encoding="utf-8") == "the newer node's key"
    assert (_aside(mac) / ".dkg" / "wallets.key").read_text(encoding="utf-8") == "node key"
    assert "WARN" in result.stdout and str(_aside(mac) / ".dkg") in result.stdout and "keys" in result.stdout


def test_a_checkout_that_can_not_be_moved_stays_where_it_is(mac):
    result = _move(mac, extra='mv() { case "$1" in *agent-blackbox) return 1 ;; esac; command mv "$@"; }')
    assert result.returncode == 0 and mac["ours"].is_dir() and "stays at" in result.stdout, result.stdout + result.stderr


def test_the_installer_has_no_line_that_deletes_a_checkout():
    for name in ("move_onto_existing_hermes", "retire_checkout"):
        assert not re.search(r'rm -rf "\$\{?(ours|repo|kept)', _body(name)), name


def test_what_matters_is_said_before_anything_that_can_fail(mac):
    """A folder `du` can not read ended the run after the move, with nothing said."""
    result = _move(mac, extra='du() { echo "du: cannot read" >&2; return 1; }')
    assert result.returncode == 0, result.stdout + result.stderr
    assert str(_aside(mac)) in result.stdout and f"rm -rf {_aside(mac)}" in result.stdout and "Done:" in result.stdout


# ── The node's folder (its keys and graph) ──────────────────────────────────────────────────────

ANOTHER_DISK = """df() { case "$*" in *agent-blackbox*) d=disk1 ;; *) d=disk2 ;; esac; printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\n/dev/%s 1 1 99999999 1%% /%s\\n' "$d" "$d"; }"""


def _node(mac: dict) -> Path:
    return mac["hermes_home"] / "blackbox" / "node" / ".dkg"


def test_on_the_same_disk_the_node_is_moved_in_one_step(mac):
    result = _move(mac)
    assert result.returncode == 0 and (_node(mac) / "wallets.key").read_text(encoding="utf-8") == "node key"
    assert not (_aside(mac) / ".dkg").exists()


def test_across_disks_the_node_is_copied_checked_and_the_old_one_kept(mac):
    result = _move(mac, extra=ANOTHER_DISK)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (_node(mac) / "wallets.key").read_text(encoding="utf-8") == "node key"
    assert (_aside(mac) / ".dkg" / "wallets.key").read_text(encoding="utf-8") == "node key", "the old one stays until it is proven"
    assert [p.name for p in _node(mac).parent.iterdir()] == [".dkg"], "no half copy is left"


@pytest.mark.parametrize("broken", ['cp() { mkdir -p "${@: -1}"; echo half >"${@: -1}/wallets.key"; return 1; }',
                                    'cp() { mkdir -p "${@: -1}"; echo half >"${@: -1}/wallets.key"; }'],
                         ids=["the-disk-is-full", "the-copy-differs"])
def test_a_copy_that_is_not_whole_never_takes_the_nodes_place(mac, broken):
    result = _move(mac, extra=f"{ANOTHER_DISK}\n{broken}")
    assert result.returncode == 1 and not _node(mac).exists(), result.stdout + result.stderr
    assert (mac["ours"] / ".dkg" / "wallets.key").read_text(encoding="utf-8") == "node key"
    assert "keys" in result.stdout and str(mac["ours"] / ".dkg") in result.stdout
    again = _move(mac, extra=ANOTHER_DISK)
    assert again.returncode == 0 and (_node(mac) / "wallets.key").read_text(encoding="utf-8") == "node key", again.stdout


def test_a_half_copy_an_interrupted_run_left_is_not_taken_for_the_node(mac):
    half = _node(mac).with_name(".dkg.incoming")
    half.mkdir(parents=True)
    (half / "wallets.key").write_text("hal", encoding="utf-8")
    assert _move(mac, extra=ANOTHER_DISK).returncode == 0
    assert (_node(mac) / "wallets.key").read_text(encoding="utf-8") == "node key" and not half.exists()


def test_a_system_service_that_still_points_at_the_old_folder_is_named(mac):
    """Root's unit: this account can not take it away, so the person is told, with the command."""
    units = mac["tmp"] / "etc-systemd"
    units.mkdir()
    unit = units / "blackbox-dkg.service"
    unit.write_text(f"Environment=DKG_HOME={mac['ours']}/.dkg\n", encoding="utf-8")
    units.chmod(0o555)
    try:
        result = _move(mac)
    finally:
        units.chmod(0o755)
    assert result.returncode == 0 and unit.exists()
    assert "WARN" in result.stdout and f"sudo systemctl disable --now blackbox-dkg && sudo rm {unit}" in result.stdout, result.stdout


def test_a_move_that_stops_after_the_command_changed_leaves_a_note_and_a_finished_one_does_not(mac):
    note = mac["hermes_home"] / "blackbox" / "moving-from"
    _hermes(mac["desktop"] / ".hermes" / "bin" / "hermes", install_dir=mac["desktop"], calls=mac["calls"], setup_ok=False)
    assert _move(mac).returncode == 1 and note.read_text(encoding="utf-8") == f"{mac['ours']}\n"
    _hermes(mac["desktop"] / ".hermes" / "bin" / "hermes", install_dir=mac["desktop"], calls=mac["calls"])
    assert _move(mac).returncode == 0 and not note.exists()


#: GNU cp (Linux) copies a socket as a socket where BSD cp (macOS) skips it: this stands in for it on any
#: system (CI's Linux runner left the dead node.sock in the moved folder).
GNU_CP = """#!{python}
import os, socket, subprocess, sys
done = subprocess.run(["/bin/cp", *sys.argv[1:]]).returncode
source, target = sys.argv[-2], sys.argv[-1]
for folder, _dirs, names in os.walk(source):
    for name in names:
        path = os.path.join(folder, name)
        if os.path.exists(path) and not os.path.islink(path) and (os.stat(path).st_mode & 0o170000) == 0o140000:
            copy = os.path.join(target, os.path.relpath(path, source))
            if not os.path.exists(copy):   # bound from its folder: a socket path is short (104 bytes on macOS)
                here = os.getcwd()
                os.chdir(os.path.dirname(copy))
                socket.socket(socket.AF_UNIX).bind(os.path.basename(copy))
                os.chdir(here)
sys.exit(done)
"""


@pytest.mark.parametrize("copier", ["the system's cp", "GNU cp"])
def test_a_node_with_a_socket_and_a_dangling_link_is_moved_across_disks(mac, copier):
    import socket
    import sys
    if copier == "GNU cp":
        fake_bin = mac["tmp"] / "fakebin"
        fake_bin.mkdir(exist_ok=True)
        (fake_bin / "cp").write_text(GNU_CP.format(python=sys.executable), encoding="utf-8")
        (fake_bin / "cp").chmod(0o755)
    here = Path.cwd()
    os.chdir(mac["ours"] / ".dkg")
    try:
        server = socket.socket(socket.AF_UNIX)
        server.bind("node.sock")
    finally:
        os.chdir(here)
    (mac["ours"] / ".dkg" / "old-log").symlink_to(mac["tmp"] / "gone.log")
    try:
        result = _move(mac, extra=ANOTHER_DISK)
    finally:
        server.close()
    assert result.returncode == 0, result.stdout + result.stderr
    assert (_node(mac) / "wallets.key").read_text(encoding="utf-8") == "node key"
    assert os.readlink(_node(mac) / "old-log") == str(mac["tmp"] / "gone.log") and not (_node(mac) / "node.sock").exists()
