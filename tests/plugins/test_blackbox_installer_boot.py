"""B10 contract: the installer registers boot persistence (KI-022, KI-032).

Script-level structural checks (the live reboot test runs on the dev
droplet and its evidence lives in the build worklog): the service units
exist in the installer with the right shape, the token gets owner-only
permissions, and registration runs in the install sequence.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest


INSTALLER = (
    Path(__file__).resolve().parents[2] / "scripts" / "blackbox-install.sh"
)


def _src() -> str:
    return INSTALLER.read_text(encoding="utf-8")


def test_boot_service_function_exists_and_runs_in_main():
    src = _src()
    assert "register_boot_service()" in src
    main_body = src.split("main() {", 1)[1]
    assert "register_boot_service" in main_body
    # Runs BEFORE the dashboard starts (KI-529): the dashboard's first sync restarts the node, and
    # only a node already held by its service is restarted through it instead of behind it.
    assert main_body.index("register_boot_service") < main_body.index("start_dashboard")
    assert main_body.index("register_boot_service") < main_body.index("next_steps")


def test_systemd_unit_shape():
    src = _src()
    assert "blackbox-dkg.service" in src
    assert "Restart=on-failure" in src
    assert "WantedBy=multi-user.target" in src
    assert "start --foreground" in src  # systemd owns the lifecycle, no daemonize
    assert "DKG_HOME=$BLACKBOX_DKG_HOME" in src


def test_systemd_unit_keeps_steady_state_sync_enabled():
    """KI-044 regression: the boot service must run with connection-time meta
    sync ON — it is what delivers context-graph authority to subscribers.
    The =0 bootstrap values are for the supervised install transfer only;
    a unit that disables them makes every community-graph subscribe fail
    closed with CONTEXT_GRAPH_AUTHORITY_UNAVAILABLE after the first reboot.
    """
    src = _src()
    unit = src.split("[Unit]", 1)[1].split("UNIT", 1)[0]
    assert "DKG_SYNC_ON_CONNECT_ENABLED=1" in unit
    assert "DKG_SYNC_ON_CONNECT_ENABLED=0" not in unit


def test_systemd_unit_leaves_the_reconciler_to_config_and_carries_the_stream_switch():
    """KI-282: the periodic sync reconciler is chosen per graph in config.json
    (off for Umanitek's default graph on DKG 10.0.21). An environment value in
    the unit would override that choice, so the unit must not set it. The exact
    batch stream, by contrast, exists ONLY as an environment switch: without it
    a service-started node recovers the graph about 8x slower."""
    unit = _src().split("[Unit]", 1)[1].split("UNIT", 1)[0]
    assert "DKG_SYNC_RECONCILER_ENABLED" not in unit
    assert "Environment=DKG_EXACT_BATCH_STREAM_ENABLED=$BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED" in unit
    assert "Environment=DKG_VM_RECOVERY_PREFETCH_ENABLED=$BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED" in unit


def test_systemd_unit_clears_orphaned_daemons():
    """KI-045 regression: DKG CLI commands auto-spawn a detached daemon when
    none is running; that orphan holds daemon.pid and crash-loops the unit
    forever. The unit must stop any orphan before starting and own the stop.
    """
    src = _src()
    unit = src.split("[Unit]", 1)[1].split("UNIT", 1)[0]
    assert "ExecStartPre=-" in unit  # '-' prefix: no orphan present is not an error
    assert "stop" in unit.split("ExecStartPre=-", 1)[1].split("\n", 1)[0]
    assert "ExecStop=" in unit


def test_launchd_plist_shape():
    src = _src()
    assert "ai.umanitek.blackbox-dkg.plist" in src
    assert "<key>RunAtLoad</key><true/>" in src
    assert "<key>KeepAlive</key>" in src


def test_token_permissions_tightened():
    """KI-032: any local process reading the token bypasses every gate."""
    src = _src()
    assert "secure_dkg_token_perms" in src
    assert "chmod 600" in src


def test_disable_instructions_documented():
    src = _src()
    assert "systemctl disable --now blackbox-dkg" in src
    assert "launchctl unload" in src


# ---------------------------------------------------------------- the dashboard (KI-296)


def _dashboard_function() -> str:
    import re
    match = re.search(r"^register_dashboard_service\(\) \{.*?\n\}", _src(), re.DOTALL | re.MULTILINE)
    assert match is not None
    # With the function that works out the service's PATH, which it calls (BB-LINUX-093 review).
    # and the check it runs before the dashboard (BB-379).
    return "\n".join([*(_top_level_function(name) for name in ("blackbox_dashboard_service_path", "shell_quoted", "entry_check_command")),
                      match.group(0)])


def test_dashboard_service_is_registered_after_the_node_in_main():
    """KI-296: a rebooted machine got its DKG node back but not the dashboard, whose
    worker refreshes the rules and whose health poll drives the community pulse."""
    main_body = _src().split("main() {", 1)[1]
    assert main_body.index("register_boot_service") < main_body.index("register_dashboard_service")
    assert main_body.index("register_dashboard_service") < main_body.index("next_steps")


def test_dashboard_unit_starts_after_the_node_and_runs_the_dashboard():
    unit = _dashboard_function().split("[Unit]", 1)[1].split("DASHUNIT", 1)[0]
    assert "After=network-online.target blackbox-dkg.service" in unit
    assert "ExecStart=$HERMES_BIN blackbox dashboard" in unit
    assert "Environment=HERMES_HOME=$HERMES_HOME" in unit
    assert "Restart=always" in unit   # Linux round L1: on-failure left a SIGTERM'd dashboard down


def test_dashboard_service_respects_auto_dashboard_off():
    body = _dashboard_function()
    assert body.index('case "$BLACKBOX_AUTO_DASHBOARD"') < body.index("[Unit]")


def _register_dashboard_as_a_user(tmp_path):
    """Runs the real ``register_dashboard_service`` on a Linux-shaped sandbox as a non-root user: systemctl
    and ``ensure_user_lingering`` are stubs that record what they are asked. Returns (result, calls file)."""
    import shutil
    import subprocess
    if shutil.which("bash") is None:
        import pytest
        pytest.skip("needs bash")
    stubs = tmp_path / "bin"
    stubs.mkdir()
    calls = tmp_path / "systemctl.calls"
    for name, body in (("systemctl", f'echo "$*" >> "{calls}"'), ("node", "exit 0"), ("uname", "echo Linux"),
                       ("hermes", "exit 0")):
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)
    script = "\n".join([
        "set -euo pipefail",
        "ok() { echo \"OK $*\"; }", "warn() { echo \"WARN $*\"; }", "step() { :; }",
        "id() { echo 1000; }",           # a non-root user: the unit goes under $HOME
        f'ensure_user_lingering() {{ echo "linger" >> "{calls}"; }}',   # its own tests: test_blackbox_install_user_linger.py
        f"HOME={tmp_path}", f"HERMES_HOME={tmp_path}/.hermes", f"BLACKBOX_HOME={tmp_path}/.hermes/blackbox", f"HERMES_BIN={stubs}/hermes",
        "BLACKBOX_AUTO_DASHBOARD=1", "BLACKBOX_DASHBOARD_RESTART_PENDING=false",
        _installer_constant("BLACKBOX_SERVICE_SYSTEM_PATH"),
        _top_level_function("through_engine_link"), _top_level_function("blackbox_unit_values_plain"), _dashboard_function(),
        "register_dashboard_service",
    ])
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                            env={"PATH": f"{stubs}:/usr/bin:/bin"}, check=False)
    return result, calls


@pytest.mark.live_system_guard_bypass   # systemctl is a stub that records its arguments
def test_dashboard_service_is_written_and_enabled_on_a_systemd_machine(tmp_path):
    """A non-root user gets a user unit under $HOME, and systemctl is asked to enable it."""
    result, calls = _register_dashboard_as_a_user(tmp_path)
    stubs = tmp_path / "bin"
    assert result.returncode == 0, result.stderr
    unit = tmp_path / ".config" / "systemd" / "user" / "blackbox-dashboard.service"
    assert f"ExecStart={stubs}/hermes blackbox dashboard" in unit.read_text()
    # a new unit is enabled AND started now, through systemd (KI-455: restart = start for a new unit)
    assert "--user enable blackbox-dashboard" in calls.read_text()
    assert "--user restart blackbox-dashboard" in calls.read_text()
    # a node the dashboard's sync restarts inherits this PATH: it must reach lsof too (KI-427)
    assert "/usr/sbin" in unit.read_text().split("Environment=PATH=", 1)[1].splitlines()[0].split(":")


@pytest.mark.live_system_guard_bypass   # systemctl and lingering are stubs that record what they are asked
def test_the_dashboard_service_bounds_its_memory_arenas(tmp_path):
    """Every reading of the threat graph's lists runs on a new thread; without a limit each may leave its freed memory
    in an arena of its own (measured after the same first download of 1.16 M names: 508 MB, 347 MB with the limit). And
    glibc keeps large blocks once it has freed one, unless its limit for returning them is set (2,500 recorded calls
    with rule refreshes: 300 MB with the arena limit alone, 199 MB with both)."""
    result, _calls = _register_dashboard_as_a_user(tmp_path)
    assert result.returncode == 0, result.stderr
    unit = (tmp_path / ".config" / "systemd" / "user" / "blackbox-dashboard.service").read_text(encoding="utf-8")
    service = unit.split("[Service]", 1)[1].split("[Install]", 1)[0].splitlines()
    assert "Environment=MALLOC_ARENA_MAX=2" in service
    assert "Environment=MALLOC_MMAP_THRESHOLD_=262144" in service


@pytest.mark.live_system_guard_bypass   # systemctl and lingering are stubs that record what they are asked
def test_a_user_dashboard_service_turns_lingering_on_without_the_node(tmp_path):
    """Live round 4 (2026-12-10): an install without the threat-graph node (``--skip-dkg``) never asked for
    lingering, since only the node's user unit did. On a server the dashboard (which carries SSH access, the
    freeze and the organisation's line) then stopped at every logout: the joined machine went silent."""
    result, calls = _register_dashboard_as_a_user(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "linger" in calls.read_text().splitlines()


# ------------------------------------------- an update restarts the running dashboard (KI-300)


def _start_dashboard_run(tmp_path, *, running: bool, marker: str | None):
    """Run the real start_dashboard() with a real git checkout, a curl stub that
    says whether a dashboard answers, and run_detached recorded instead of run."""
    import re
    import subprocess
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    (repo / "f").write_text("x")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.com", "commit", "-qm", "v"],
                   cwd=repo, check=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=False).stdout.strip()
    home = tmp_path / ".hermes"
    if marker is not None:
        (home / "blackbox").mkdir(parents=True)
        (home / "blackbox" / ".dashboard-revision").write_text((head if marker == "HEAD" else marker) + "\n")
    stubs = tmp_path / "bin"
    stubs.mkdir()
    (stubs / "curl").write_text(f"#!/bin/sh\nexit {0 if running else 7}\n")
    (stubs / "curl").chmod(0o755)
    launched = tmp_path / "launched"
    (stubs / "uname").write_text("#!/bin/sh\necho Linux\n")   # no machine's own launchd or units
    (stubs / "uname").chmod(0o755)
    func = re.search(r"^start_dashboard\(\) \{.*?\n\}", _src(), re.DOTALL | re.MULTILINE).group(0)
    script = "\n".join([
        "set -euo pipefail", "ok() { :; }", "warn() { :; }", "step() { :; }", "heading() { :; }",
        "sleep() { :; }", f'run_detached() {{ echo launched >> "{launched}"; }}',
        # No systemd manager answers here: the installer launches the one dashboard itself (with one,
        # it defers to the unit, BB-LINUX-093; test_blackbox_installer_dashboard_supervisor.py).
        "linux_services_unavailable() { echo 'no manager'; return 0; }",
        f"HOME={tmp_path}", f"BLACKBOX_SYSTEMD_DIR={tmp_path}/systemd",
        f"HERMES_HOME={home}", f"REPO_DIR={repo}", "HERMES_BIN=/bin/true", "BLACKBOX_AUTO_DASHBOARD=1",
        "BLACKBOX_DASHBOARD_RESTART_PENDING=false", _installer_constant("BLACKBOX_DASHBOARD_LAUNCHD_LABEL"),
        _top_level_function("blackbox_dashboard_supervisor"), func, "start_dashboard",
    ])
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                            env={"PATH": f"{stubs}:/usr/bin:/bin"}, check=False)
    assert result.returncode == 0, result.stderr
    revision = (home / "blackbox" / ".dashboard-revision")
    return launched.exists(), (revision.read_text().strip() if revision.exists() else ""), head


@pytest.mark.live_system_guard_bypass   # a throwaway temp repo and stubs, never the real checkout
def test_an_update_restarts_a_dashboard_running_older_code(tmp_path):
    """KI-300: re-running the installer updated the code but left the old dashboard
    process running the old code ("Dashboard already running") until a reboot."""
    launched, revision, head = _start_dashboard_run(tmp_path, running=True, marker="0" * 40)
    assert launched and revision == head


@pytest.mark.live_system_guard_bypass   # a throwaway temp repo and stubs, never the real checkout
def test_a_dashboard_already_running_the_current_code_is_left_alone(tmp_path):
    launched, _, _ = _start_dashboard_run(tmp_path, running=True, marker="HEAD")
    assert not launched


@pytest.mark.live_system_guard_bypass   # a throwaway temp repo and stubs, never the real checkout
def test_a_first_launch_records_the_revision(tmp_path):
    launched, revision, head = _start_dashboard_run(tmp_path, running=False, marker=None)
    assert launched and revision == head


# ------------------------------- the boot units carry the node's environment-only settings (KI-308)

def _top_level_function(name: str) -> str:
    """The text of one top-level shell function of the installer."""
    src = _src()
    start = src.index(f"\n{name}() {{\n") + 1
    return src[start:src.index("\n}\n", start) + 3]


_NODE_SETTINGS = {
    "BLACKBOX_DKG_HOME": "/srv/bb/.dkg",
    "BLACKBOX_DKG_BIN": "/srv/bb/dkg/node_modules/.bin/dkg",
    "BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED": "1",
    "BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED": "1",
    "BLACKBOX_DKG_NODE_OPTIONS": "--enable-source-maps --max-old-space-size=6144",
    "BLACKBOX_DKG_STORE_QUEUE_LIMIT": "512",
    "BLACKBOX_DKG_LIST_CONTEXT_GRAPHS_PROJECTION": "1",
}


def _installed_dkg_bin(tmp_path) -> str:
    """A stand-in node binary: register_boot_service registers nothing for a missing one."""
    dkg = tmp_path / "dkg" / "node_modules" / ".bin" / "dkg"
    dkg.parent.mkdir(parents=True, exist_ok=True)
    dkg.write_text("#!/bin/sh\nexit 0\n")
    dkg.chmod(0o755)
    return str(dkg)


def _installer_constant(name: str) -> str:
    """The `NAME=value` line the installer sets at its top level, so the sandbox cannot drift from it."""
    import re
    match = re.search(rf"^{name}=\S+", _src(), re.MULTILINE)
    assert match is not None, name
    return match.group(0)


def _register_boot_service(tmp_path, os_name: str, launchctl: str = "exit 0", extra: tuple[str, ...] = ()):
    """Run the real register_boot_service in a sandbox shaped like *os_name* (*launchctl*: the
    stub's body)."""
    import shutil
    import subprocess
    if shutil.which("bash") is None:
        pytest.skip("needs bash")
    stubs = tmp_path / "bin"
    stubs.mkdir(exist_ok=True)
    for name, body in (("uname", f"echo {os_name}"), ("node", "exit 0"), ("systemctl", "exit 0"),
                       ("launchctl", launchctl), ("sleep", "exit 0")):
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)
    script = "\n".join([
        "set -euo pipefail",
        "ok() { :; }", "warn() { echo \"WARN $*\"; }", "step() { :; }", "heading() { :; }",
        "secure_dkg_token_perms() { :; }", "id() { echo 1000; }",
        "hand_dkg_node_to_service() { :; }", "ensure_user_lingering() { :; }",   # own tests: test_blackbox_install_node_handover.py, _user_linger.py
        "blackbox_dkg_answers() { return 1; }", "blackbox_dkg_owned_by() { return 1; }", "blackbox_dkg_stop_and_wait() { :; }",
        *extra,
        f"HOME={tmp_path}",
        *(f"{key}='{value}'" for key, value in _NODE_SETTINGS.items()),
        f"BLACKBOX_DKG_BIN='{_installed_dkg_bin(tmp_path)}'",
        f"BLACKBOX_DKG_OXIGRAPH_PATH_DIR='{tmp_path}/.dkg/oxigraph-on-path'",
        _installer_constant("BLACKBOX_DKG_LAUNCHD_LABEL"),   # the script's own top-level value
        _installer_constant("BLACKBOX_SERVICE_SYSTEM_PATH"),
        _installer_constant("BLACKBOX_LAUNCHD_GONE_TRIES"),
        _top_level_function("xml_escape"), _top_level_function("through_engine_link"), _top_level_function("blackbox_unit_values_plain"),
        _top_level_function("blackbox_dkg_launchd_error_log"), _top_level_function("register_boot_service"),
        _top_level_function("blackbox_launchd_wait_gone"), _top_level_function("blackbox_launchd_reload"),
        "register_boot_service",
    ])
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                            env={"PATH": f"{stubs}:/usr/bin:/bin"}, check=False)
    assert result.returncode == 0, result.stderr


def _expected_node_environment():
    return {
        "DKG_EXACT_BATCH_STREAM_ENABLED": "1",
        "DKG_VM_RECOVERY_PREFETCH_ENABLED": "1",
        "NODE_OPTIONS": "--enable-source-maps --max-old-space-size=6144",
        "DKG_STORE_QUEUE_LIMIT": "512",
    }


def test_the_systemd_unit_starts_the_node_with_its_limits_and_switches(tmp_path):
    _register_boot_service(tmp_path, "Linux")
    unit = (tmp_path / ".config" / "systemd" / "user" / "blackbox-dkg.service").read_text()

    environment = {}
    for line in unit.splitlines():
        if line.startswith("Environment="):
            assignment = line[len("Environment="):].strip('"')
            key, _, value = assignment.partition("=")
            environment[key] = value

    for key, value in _expected_node_environment().items():
        assert environment.get(key) == value, key
    assert "DKG_LIST_CONTEXT_GRAPHS_PROJECTION" not in environment   # install-time only
    assert "/usr/sbin" in environment["PATH"].split(":")   # lsof (KI-427)
    # the node's Oxigraph on a glibc Linux it takes for musl (BB-LINUX-052), in the start and the stop
    assert f"{tmp_path}/.dkg/oxigraph-on-path" in environment["PATH"].split(":")
    start_pre = next(line for line in unit.splitlines() if line.startswith("ExecStartPre="))
    assert f"{tmp_path}/.dkg/oxigraph-on-path" in start_pre


def test_the_macos_login_item_starts_the_node_with_its_limits_and_switches(tmp_path):
    import plistlib

    _register_boot_service(tmp_path, "Darwin")
    plist = plistlib.loads((tmp_path / "Library" / "LaunchAgents" / "ai.umanitek.blackbox-dkg.plist").read_bytes())

    environment = plist["EnvironmentVariables"]
    for key, value in _expected_node_environment().items():
        assert environment.get(key) == value, key
    assert "DKG_LIST_CONTEXT_GRAPHS_PROJECTION" not in environment   # install-time only
    assert environment["DKG_SYNC_ON_CONNECT_ENABLED"] == "1"
    assert environment["DKG_HOME"] == "/srv/bb/.dkg"
    # launchd has no journal: the node's errors under the LaunchAgent land next to its own log (KI-426)
    assert plist["StandardErrorPath"] == "/srv/bb/.dkg/launchd-errors.log"
    assert "StandardOutPath" not in plist   # errors only: the node writes its own log
    # KI-427: the node runs lsof (macOS keeps it only in /usr/sbin) and refuses to start without it
    assert "/usr/sbin" in environment["PATH"].split(":")


def test_a_plist_value_is_escaped_as_xml_text(tmp_path):
    settings_with_markup = dict(_NODE_SETTINGS, BLACKBOX_DKG_HOME="/srv/a&b<c>/.dkg")
    import plistlib
    import subprocess
    stubs = tmp_path / "bin"
    stubs.mkdir()
    for name, body in (("uname", "echo Darwin"), ("node", "exit 0"), ("launchctl", "exit 0")):
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)
    script = "\n".join([
        "set -euo pipefail", "ok() { :; }", "warn() { :; }", "step() { :; }", "heading() { :; }",
        "secure_dkg_token_perms() { :; }", "hand_dkg_node_to_service() { :; }", "ensure_user_lingering() { :; }", f"HOME={tmp_path}",
        *(f"{key}='{value}'" for key, value in settings_with_markup.items()),
        f"BLACKBOX_DKG_BIN='{_installed_dkg_bin(tmp_path)}'",
        f"BLACKBOX_DKG_OXIGRAPH_PATH_DIR='{tmp_path}/.dkg/oxigraph-on-path'",
        _installer_constant("BLACKBOX_DKG_LAUNCHD_LABEL"),   # the script's own top-level value
        _installer_constant("BLACKBOX_SERVICE_SYSTEM_PATH"),
        _top_level_function("xml_escape"), _top_level_function("through_engine_link"), _top_level_function("blackbox_unit_values_plain"), _top_level_function("blackbox_dkg_launchd_error_log"), _top_level_function("register_boot_service"), "register_boot_service",
    ])
    subprocess.run(["bash", "-c", script], check=True, env={"PATH": f"{stubs}:/usr/bin:/bin"})

    plist = plistlib.loads((tmp_path / "Library" / "LaunchAgents" / "ai.umanitek.blackbox-dkg.plist").read_bytes())
    assert plist["EnvironmentVariables"]["DKG_HOME"] == "/srv/a&b<c>/.dkg"


def test_an_unchanged_login_item_is_left_running_and_a_changed_one_is_reloaded_once(tmp_path):
    """KI-533 (E2E full3, 2026-11-22): every run did `launchctl unload` + `load` back to back — the new
    job started while the old node still ran, exited "Daemon already running", and launchd
    relaunched the node 4 times in 90 s. An unchanged definition launchd holds is left alone; a
    changed one is reloaded once, through the reload that waits for the old job to go."""
    calls = tmp_path / "launchctl-calls"
    loaded = tmp_path / "loaded"   # whether launchd holds the job (the stub's state)
    stub = (f'echo "$1" >> {calls}\n'
            f'case "$1" in print) [ -f {loaded} ] || exit 113; exit 0;; '
            f'bootout) rm -f {loaded}; exit 0;; bootstrap) : > {loaded}; exit 0;; esac\nexit 0')
    _register_boot_service(tmp_path, "Darwin", launchctl=stub)
    first = calls.read_text().split()
    assert "unload" not in first and "load" not in first
    assert first.index("bootout") < first.index("bootstrap")
    calls.write_text("")
    _register_boot_service(tmp_path, "Darwin", launchctl=stub)
    again = calls.read_text().split()
    assert "bootout" not in again and "bootstrap" not in again and "unload" not in again, again


def test_the_installer_s_own_node_is_gone_before_launchd_starts_the_node_once(tmp_path):
    """KI-541 (E2E full5 2026-11-22): loading the LaunchAgent starts the node (RunAtLoad) while the
    installer's own copy still served — launchd's start exited "Daemon already running" and was
    retried. The installer's copy is stopped first; the node profile is written before any start."""
    calls = tmp_path / "calls"
    calls.write_text("")
    hermes = tmp_path / "bin" / "hermes"
    hermes.parent.mkdir(exist_ok=True)
    hermes.write_text(f'#!/bin/sh\necho "hermes $*" >> {calls}\n')
    hermes.chmod(0o755)
    stub = f'echo "launchctl $1" >> {calls}\ncase "$1" in print) exit 113;; esac\nexit 0'
    _register_boot_service(tmp_path, "Darwin", launchctl=stub, extra=(
        f"HERMES_BIN={hermes}",
        "blackbox_dkg_answers() { return 0; }",            # the installer's own copy serves
        f'blackbox_dkg_stop_and_wait() {{ echo "stop installer copy" >> {calls}; }}'))
    lines = calls.read_text().splitlines()
    assert lines[0] == "hermes blackbox sync --node-profile-only", lines
    assert lines.index("stop installer copy") < lines.index("launchctl bootstrap"), lines


def _unit_lines(tmp_path) -> list[str]:
    return (tmp_path / ".config" / "systemd" / "user" / "blackbox-dkg.service").read_text().splitlines()


def test_on_a_small_machine_the_node_unit_caps_the_node_and_its_store_together(tmp_path):
    """BB-PENDING-980c58 (live round 6): on 4 GB the store was killed by the machine's out-of-memory
    killer with 40 MB left. The unit carries the cap prepare_blackbox_dkg_process_environment chose
    (sync/process_limits.memory_cap); Oxigraph is the node's child, so one cgroup holds both."""
    _register_boot_service(tmp_path, "Linux", extra=("BLACKBOX_DKG_MEMORY_MAX_MB=2922", _top_level_function("blackbox_dkg_memory_cap_lines")))
    lines = _unit_lines(tmp_path)
    service = lines[lines.index("[Service]"):lines.index("[Install]")]
    assert "MemoryMax=2922M" in service


def test_a_capped_unit_keeps_the_node_alive_when_its_store_is_killed_and_bounds_its_arenas(tmp_path):
    """BB-028 (live round 6): systemd's default OOMPolicy=stop ends the whole unit when the kernel
    kills inside it, so a store killed at the cap took the node and its sync down. continue lets the
    node respawn its store and resume; glibc's arena limit keeps the store's anonymous memory small."""
    _register_boot_service(tmp_path, "Linux", extra=("BLACKBOX_DKG_MEMORY_MAX_MB=2532", _top_level_function("blackbox_dkg_memory_cap_lines")))
    lines = _unit_lines(tmp_path)
    service = lines[lines.index("[Service]"):lines.index("[Install]")]
    assert "OOMPolicy=continue" in service
    assert "Environment=MALLOC_ARENA_MAX=2" in service
    assert "Restart=on-failure" in service, "a killed node itself still comes back"


def test_a_4_gb_machine_without_swap_gets_a_hard_cap_and_nothing_that_stalls_the_node(tmp_path):
    """BB-LINUX-158 (live, 4 GB, no swap): MemoryHigh stalled the node and its store together in the first sync,
    with 870 MB free on the machine, until the node's supervisor killed the node. The real sizing helper on a
    3,896 MB machine, through the installer's real sizing and unit functions."""
    import os
    import subprocess
    import sys

    from tests.plugins._blackbox_installer_shell import functions_with_callees

    root = INSTALLER.parents[1]
    helpers, venv = tmp_path / "helpers", tmp_path / "venv" / "bin"
    helpers.mkdir()
    venv.mkdir(parents=True)
    (helpers / "blackbox-dkg-runtime-fingerprint.py").write_text(
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('real', {str(root / 'scripts' / 'blackbox-dkg-runtime-fingerprint.py')!r})\n"
        "real = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(real)\n"
        "real.process_limits.effective_memory_mb = lambda: 3896\nsys.exit(real.main())\n", encoding="utf-8")
    (venv / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    (venv / "python").chmod(0o755)
    stubs = {"ok", "warn"}
    program = "\n".join([
        "ok() { :; }", 'warn() { echo "$*" >&2; }',
        functions_with_callees(_src(), ["prepare_blackbox_dkg_process_environment", "blackbox_dkg_memory_cap_lines"], provided=stubs),
        "prepare_blackbox_dkg_process_environment || exit 1", "blackbox_dkg_memory_cap_lines"])
    env = {**os.environ, "BLACKBOX_HELPER_DIR": str(helpers), "BLACKBOX_PLUGIN_DIR": str(root / "plugins" / "blackbox"),
           "VENV_DIR": str(venv.parent), "BLACKBOX_DKG_HOME": str(tmp_path / "dkg"), "BLACKBOX_DKG_STORE_QUEUE_LIMIT": "512"}
    env.pop("NODE_OPTIONS", None)
    ran = subprocess.run(["bash", "-c", program], env=env, capture_output=True, text=True, timeout=60, check=False)
    assert ran.returncode == 0, ran.stderr
    assert ran.stdout.splitlines() == ["MemoryMax=2532M", "OOMPolicy=continue", "Environment=MALLOC_ARENA_MAX=2",
                                       "Environment=DKG_CATCHUP_MAX_CONCURRENT_PEERS=1"], ran.stderr


def test_a_capped_unit_reads_shared_memory_from_as_few_peers_as_the_installers_own_node(tmp_path):
    """BB-LINUX-158 (live, 4 GB): the limit reached only the node the installer runs; the service ran on DKG's
    default of 4, and shared-memory reads kept the verified download waiting for hours."""
    chosen = re.search(r'^BLACKBOX_DKG_CATCHUP_MAX_CONCURRENT_PEERS="(\d+)"$', _src(), re.MULTILINE)[0]
    _register_boot_service(tmp_path, "Linux", extra=("BLACKBOX_DKG_MEMORY_MAX_MB=2532", chosen, _top_level_function("blackbox_dkg_memory_cap_lines")))
    lines = _unit_lines(tmp_path)
    assert "Environment=DKG_CATCHUP_MAX_CONCURRENT_PEERS=1" in lines[lines.index("[Service]"):lines.index("[Install]")]


def test_without_a_cap_the_node_unit_has_no_memory_lines(tmp_path):
    _register_boot_service(tmp_path, "Linux", extra=(_top_level_function("blackbox_dkg_memory_cap_lines"),))
    assert not [line for line in _unit_lines(tmp_path)
                if line.startswith(("MemoryHigh=", "MemoryMax=", "OOMPolicy=", "Environment=MALLOC_ARENA_MAX=", "Environment=DKG_CATCHUP_"))]

