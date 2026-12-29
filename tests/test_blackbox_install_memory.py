"""The installer warns on a machine with less memory than the threat-graph node needs (FIX-0623),
and does not set the node up where it can not run (BB-011).

BB-LINUX-036: on a 6 GB Linux machine with no swap the kernel's out-of-memory killer stopped
Blackbox's DKG node during a sync. Owner decision D-17: say 8 GB is needed and warn below it; the
install goes on (the node restarts by itself, agents keep working). The node's memory caps wait for
a measurement on a 6 GB VM.

BB-011 / BBD-015: on 2 GB the node and its store never fit (measured working set during the first
sync about 3.7-4.4 GB): 21-81 out-of-memory kills per machine in 14 h, the machine starved, and
every install or update rolled back. Below the 4 GB floor (the founder's 4 GB minimum, 2026-12-03)
the installer stops before changing anything, unless the person chose an install without the node.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

INSTALLER = Path(__file__).resolve().parents[1] / "scripts" / "blackbox-install.sh"
TEXT = INSTALLER.read_text(encoding="utf-8")


def _function(name: str) -> str:
    start = TEXT.index(f"\n{name}() {{\n") + 1
    return TEXT[start:TEXT.index("\n}\n", start) + 3]


def _assignment(name: str) -> str:
    return next(line for line in TEXT.splitlines() if line.startswith(f"{name}="))


#: What /proc/meminfo's MemTotal reports on the machines the reports came from (the kernel keeps some).
TWO_GB_DROPLET_KB = "2005000"
FOUR_GB_DROPLET_KB = "4005000"


def _preflight(memory_kb: str, *, skip_dkg: bool = False, setup_only: bool = False,
               node_home: str = "") -> subprocess.CompletedProcess[str]:
    script = "\n".join([
        'ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }', 'step() { echo "STEP $1"; }', 'err() { echo "ERR $1"; }',
        f"SKIP_DKG={str(skip_dkg).lower()}", f"BLACKBOX_SETUP_ONLY={str(setup_only).lower()}",
        f"BLACKBOX_DKG_HOME='{node_home}'",
        _assignment("BLACKBOX_RECOMMENDED_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_WARN_BELOW_KB"),
        _assignment("BLACKBOX_MINIMUM_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_REFUSE_BELOW_KB"),
        _assignment("BLACKBOX_DKG_LAUNCHD_LABEL"),
        "BLACKBOX_HOME=/nonexistent-blackbox-home",
        *(_function(name) for name in ("installed_node_home", "preflight_memory")),
        f'machine_memory_kb() {{ echo "{memory_kb}"; }}', "preflight_memory",
        'echo "SKIP=$SKIP_DKG"', "echo DONE"])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def test_six_gigabytes_is_warned_and_the_install_goes_on():
    done = _preflight(str(6 * 1024 * 1024))
    assert done.returncode == 0 and "WARN Memory: this machine has 6 GB" in done.stdout and "8 GB" in done.stdout
    assert done.stdout.strip().endswith("DONE")


def test_an_eight_gigabyte_machine_passes_quietly_and_an_unreadable_size_is_not_a_warning():
    eight_reported = str(7_900_000)   # what an 8 GB machine's /proc/meminfo reports (the kernel keeps some)
    assert "OK Memory: 8 GB" in _preflight(eight_reported).stdout
    for unreadable in ("", "n/a"):
        assert "WARN" not in _preflight(unreadable).stdout


def test_the_reader_answers_on_this_machine():
    reader = subprocess.run(["bash", "-c", _function("machine_memory_kb") + "\nmachine_memory_kb"], capture_output=True,
                            text=True, timeout=30, check=False)
    assert reader.stdout.strip().isdigit() and int(reader.stdout) > 1024 * 1024


def test_a_two_gigabyte_machine_is_refused_before_anything_changes_and_told_its_way_out():
    refused = _preflight(TWO_GB_DROPLET_KB)
    assert refused.returncode != 0 and "DONE" not in refused.stdout          # BB-011: it never reaches the node setup
    assert "ERR Memory: this machine has 2 GB" in refused.stdout and "at least 4 GB" in refused.stdout
    assert "--skip-dkg" in refused.stdout                                     # the install without the node still works


def test_an_install_without_the_node_is_not_held_by_the_floor_but_setup_only_installs_the_node_and_is():
    chosen = _preflight(TWO_GB_DROPLET_KB, skip_dkg=True)
    assert chosen.returncode == 0 and chosen.stdout.strip().endswith("DONE") and "ERR" not in chosen.stdout
    # Installing into an existing Hermes sets the node up whatever --skip-dkg says: refused, and not told to use it.
    setup = _preflight(TWO_GB_DROPLET_KB, skip_dkg=True, setup_only=True)
    assert setup.returncode != 0 and "DONE" not in setup.stdout and "--skip-dkg" not in setup.stdout


def test_a_four_gigabyte_machine_installs_with_the_eight_gigabyte_warning():
    four = _preflight(FOUR_GB_DROPLET_KB)
    assert four.returncode == 0 and four.stdout.strip().endswith("DONE")
    assert "WARN Memory: this machine has 4 GB" in four.stdout and "ERR" not in four.stdout


#: BB-021: the Windows installer holds the same floor and warning line (its behaviour is driven
#: through pwsh in tests/plugins/test_blackbox_installer_windows.py; this guard needs no pwsh).
WINDOWS_INSTALLER = INSTALLER.with_name("blackbox-install.ps1")


def _product(expression: str) -> int:
    """The value of an installer constant written as whole numbers joined by * and / (left to right)."""
    assert set(expression) <= set("0123456789*/ "), expression
    parts = expression.replace("/", " / ").replace("*", " * ").split()
    value, operator = int(parts[0]), ""
    for part in parts[1:]:
        if part in "*/":
            operator = part
        else:
            value = value * int(part) if operator == "*" else value // int(part)
    return value


def _ps_number(name: str) -> int:
    lines = WINDOWS_INSTALLER.read_text(encoding="utf-8").splitlines()
    return _product(next(line for line in lines if line.startswith(f"${name} = ")).split("=", 1)[1].strip())


def _sh_number(name: str) -> int:
    return _product(_assignment(name).split("=", 1)[1].removeprefix("$((").removesuffix("))"))


def test_the_windows_installer_holds_the_same_memory_floor_and_warning_line():
    assert _ps_number("MinimumMemoryGB") == _sh_number("BLACKBOX_MINIMUM_MEMORY_GB") == 4
    assert _ps_number("MemoryRefuseBelowKB") == _sh_number("BLACKBOX_MEMORY_REFUSE_BELOW_KB")
    assert _ps_number("RecommendedMemoryGB") == _sh_number("BLACKBOX_RECOMMENDED_MEMORY_GB")
    assert _ps_number("MemoryWarnBelowKB") == _sh_number("BLACKBOX_MEMORY_WARN_BELOW_KB")


# --- BBD-015: a 2 GB machine that already has the node, and an install into an existing Hermes ---

def _node_home(tmp_path: Path) -> str:
    home = tmp_path / ".dkg"
    home.mkdir()
    (home / "config.json").write_text("{}", encoding="utf-8")
    return str(home)


@pytest.mark.parametrize("setup_only", [False, True])
def test_an_update_below_the_floor_still_delivers_protection_and_leaves_the_node_alone(tmp_path, setup_only):
    """DEC-127 (supersedes DEC-125, BBD-015): a machine below the floor that already has Blackbox is
    updated — the installer's --update and `hermes blackbox setup` (setup-only) alike — without the
    node, as --skip-dkg would; refusing it left the machine on old protection. It is told plainly
    that the node can not run here and how to stop it or remove Blackbox."""
    update = _preflight(TWO_GB_DROPLET_KB, setup_only=setup_only, node_home=_node_home(tmp_path))
    assert update.returncode == 0 and update.stdout.strip().endswith("DONE"), update.stdout + update.stderr
    assert "SKIP=true" in update.stdout and "ERR" not in update.stdout
    assert "can not run in this memory" in update.stdout and "left as it is" in update.stdout
    assert "blackbox uninstall" in update.stdout and "To stop the node:" in update.stdout


def test_a_fresh_install_below_the_floor_is_still_refused(tmp_path):
    fresh = _preflight(TWO_GB_DROPLET_KB, node_home=str(tmp_path / "no-node-yet"))
    assert fresh.returncode != 0 and "DONE" not in fresh.stdout and "Nothing was changed" in fresh.stdout


#: Every step main runs, stood in for by one that only says its name (main's ORDER is what is tested).
MAIN_STEPS = ("banner detect_os check_install_user take_install_lock move_onto_existing_hermes install_into_existing_hermes "
              "our_installed_hermes_dir install_record_begin check_git check_python ensure_node "
              "resolve_repo drop_stale_hermes_install_record set_old_launchers_aside install_python_env "
              "narrow_checkout_after_setup link_hermes refresh_blackbox_plugin_copy run_hermes_setup use_running_hermes "
              "install_dkg hermes_settings_are_readable note_earlier_settings enable_and_configure configure_blackbox_mode attach_all_agents confirm_plugin_enabled setup_llm "
              "sync_ruleset register_boot_service start_dashboard register_dashboard_service register_curator_service "
              "register_curate_watch register_lab_tunnel register_key_console preflight_system_protection install_required_helper forget_helper_download linux_hooks_only_notice "
              "install_native_notifier verify_install install_record_commit next_steps offer_model_connect").split()


def _main(memory_kb: str, *, foreign_hermes: bool, skip_dkg: bool, node_home: str = "",
          blackbox_home: str = "/nonexistent-blackbox-home") -> subprocess.CompletedProcess[str]:
    script = "\n".join([
        'ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }', 'step() { echo "STEP $1"; }', 'err() { echo "ERR $1"; }',
        *(f'{name}() {{ echo "CALL {name}"; }}' for name in MAIN_STEPS),
        "install_uses_local_checkout() { return 1; }", "other_hermes_in_home() { return 1; }", 'heading() { echo "H $1"; }',
        f"existing_foreign_hermes() {{ {'echo /usr/local/bin/hermes' if foreign_hermes else 'return 1'}; }}",
        'preflight_install() { echo "CALL preflight_install"; preflight_memory; }',
        f"SKIP_DKG={str(skip_dkg).lower()}", "BLACKBOX_SETUP_ONLY=false", f"BLACKBOX_DKG_HOME='{node_home}'",
        f"BLACKBOX_HOME='{blackbox_home}'", _assignment("BLACKBOX_DKG_LAUNCHD_LABEL"),
        _assignment("BLACKBOX_RECOMMENDED_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_WARN_BELOW_KB"),
        _assignment("BLACKBOX_MINIMUM_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_REFUSE_BELOW_KB"),
        *(_function(name) for name in ("installed_node_home", "preflight_memory")),
        f'machine_memory_kb() {{ echo "{memory_kb}"; }}', _function("main"), "main"])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def test_an_install_into_an_existing_hermes_is_refused_before_the_plugin_is_touched():
    """BBD-015: main installed (or updated) the plugin into an existing Hermes, and moved the node, before
    the floor was checked; that Hermes's setup sets the node up whatever --skip-dkg says."""
    refused = _main(TWO_GB_DROPLET_KB, foreign_hermes=True, skip_dkg=True)
    assert refused.returncode != 0 and "at least 4 GB" in refused.stdout
    assert "CALL install_into_existing_hermes" not in refused.stdout and "CALL move_onto_existing_hermes" not in refused.stdout


def test_main_checks_memory_once_and_a_fresh_install_still_gets_its_floor():
    four = _main(FOUR_GB_DROPLET_KB, foreign_hermes=True, skip_dkg=False)
    assert four.stdout.count("Memory: this machine has 4 GB") == 1 and "CALL install_into_existing_hermes" in four.stdout
    fresh = _main(TWO_GB_DROPLET_KB, foreign_hermes=False, skip_dkg=False)
    assert fresh.returncode != 0 and "CALL install_record_begin" in fresh.stdout and "CALL install_dkg" not in fresh.stdout


# --- BB-LINUX-036 / DEC-126: below the recommended memory a new node's store runs inside its cap ---

SIX_GB_LAPTOP_KB = "6040000"     # Linux round L8: 5.9 GB reported
SIXTEEN_GB_KB = "16300000"


def _store_choice(memory_kb: str, *, backend: str = "auto", node_home: str = "") -> subprocess.CompletedProcess[str]:
    """preflight_store_choice on a machine where Docker works (require_docker_for_blazegraph says yes)."""
    script = "\n".join([
        'ok() { echo "OK $1"; }', 'warn() { echo "WARN $1"; }', 'step() { echo "STEP $1"; }', 'err() { echo "ERR $1"; }',
        'require_docker_for_blazegraph() { echo "CALL docker"; return 0; }', "confirm_oxigraph_fallback() { return 1; }",
        "docker_setup_hint() { :; }", "blackbox_docker_available() { return 0; }",
        "SKIP_DKG=false BLACKBOX_SETUP_ONLY=false BLACKBOX_DKG_STORE_URL_EXPLICIT=false BLACKBOX_DOCKER_REQUIRED=true",
        f"BLACKBOX_DKG_STORE_BACKEND={backend}", f"BLACKBOX_DKG_HOME='{node_home or '/nonexistent-node-home'}'",
        _assignment("BLACKBOX_RECOMMENDED_MEMORY_GB"), _assignment("BLACKBOX_MEMORY_WARN_BELOW_KB"),
        f'machine_memory_kb() {{ echo "{memory_kb}"; }}', _function("memory_below_recommended"),
        _function("preflight_store_choice"), "preflight_store_choice",
        'echo "BACKEND=$BLACKBOX_DKG_STORE_BACKEND DOCKER=$BLACKBOX_DOCKER_REQUIRED"'])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)


def test_a_new_node_below_the_recommended_memory_gets_the_store_its_cap_holds():
    """BB-LINUX-036: on 6 GB with Docker the Blazegraph container (4g heap) sat outside the node's
    memory cap and kill count; the kernel killed the node during a normal day."""
    six = _store_choice(SIX_GB_LAPTOP_KB)
    assert six.returncode == 0, six.stderr
    assert "BACKEND=oxigraph DOCKER=false" in six.stdout and "CALL docker" not in six.stdout
    assert "--store blazegraph" in six.stdout     # the way to choose otherwise is said


def test_the_store_rule_leaves_big_machines_explicit_choices_and_existing_nodes_alone(tmp_path):
    big = _store_choice(SIXTEEN_GB_KB)
    assert "CALL docker" in big.stdout and "BACKEND=auto" in big.stdout
    chosen = _store_choice(SIX_GB_LAPTOP_KB, backend="blazegraph")
    assert "CALL docker" in chosen.stdout and "BACKEND=blazegraph" in chosen.stdout
    home = tmp_path / ".dkg"
    home.mkdir()
    (home / "config.json").write_text("{}", encoding="utf-8")
    kept = _store_choice(SIX_GB_LAPTOP_KB, node_home=str(home))
    assert "BACKEND=auto" in kept.stdout and "CALL docker" not in kept.stdout
    unknown = _store_choice("")
    assert "CALL docker" in unknown.stdout


def test_an_update_through_an_existing_hermes_below_the_floor_goes_ahead_without_the_node(tmp_path):
    """DEC-127: the hand-over into an existing Hermes (its setup is the setup-only run above) is not refused."""
    update = _main(TWO_GB_DROPLET_KB, foreign_hermes=True, skip_dkg=False, node_home=_node_home(tmp_path))
    assert "CALL install_into_existing_hermes" in update.stdout and "ERR" not in update.stdout
    assert "left as it is" in update.stdout


def test_an_existing_hermes_whose_node_is_where_its_setup_keeps_it_is_updated_below_the_floor(tmp_path):
    """Review finding (DEC-127): on the existing-Hermes path the installer's own node folder
    ($BLACKBOX_INSTALL_ROOT/.dkg, e.g. ./agent-blackbox/.dkg) is empty: `hermes blackbox setup` keeps the
    node at $BLACKBOX_HOME/node/.dkg. The floor looked only in the first, so a machine below 3.5 GB that
    already had the node was refused as a fresh install, the opposite of DEC-127."""
    blackbox_home = tmp_path / "blackbox"
    node = blackbox_home / "node" / ".dkg"
    node.mkdir(parents=True)
    (node / "config.json").write_text("{}", encoding="utf-8")
    update = _main(TWO_GB_DROPLET_KB, foreign_hermes=True, skip_dkg=False,
                   node_home=str(tmp_path / "agent-blackbox" / ".dkg"), blackbox_home=str(blackbox_home))
    assert "CALL install_into_existing_hermes" in update.stdout and "ERR" not in update.stdout, update.stdout
    assert f"the node ({node}) is left as it is" in update.stdout, update.stdout
    # and with no node in either place it is still a fresh install, refused
    (node / "config.json").unlink()
    fresh = _main(TWO_GB_DROPLET_KB, foreign_hermes=True, skip_dkg=False,
                  node_home=str(tmp_path / "agent-blackbox" / ".dkg"), blackbox_home=str(blackbox_home))
    assert fresh.returncode != 0 and "CALL install_into_existing_hermes" not in fresh.stdout, fresh.stdout
