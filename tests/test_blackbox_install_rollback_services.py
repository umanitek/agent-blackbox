"""After a rollback, every Blackbox service that ran before runs again and answers (BB-249).

Measured on macOS (2026-12-25): ``blackbox setup`` set up a second node, failed its last check and rolled back, saying
nothing was left behind. The installed node's service was never started again, the read front kept running on the
deleted folder, and every lookup stayed "could not tell" until the rules were compiled again.

The installer's real record, rollback, supervisor and reload functions run here in a sandbox home against a stand-in
service manager that keeps what each service was LOADED with, as launchd and systemd do. Nothing reaches the machine's
own services. The rules half (``blackbox read-front recompile``) is tests/plugins/test_blackbox_read_front_recompile.py.
"""

from __future__ import annotations

import shlex
from pathlib import Path

import pytest

from tests.test_blackbox_install_all_or_nothing import _assignment, _function, _run, _sandbox

LABELS = ("ai.umanitek.blackbox-dkg", "ai.umanitek.blackbox-read-front", "ai.umanitek.blackbox-dashboard")
UNITS = ("blackbox-dkg", "blackbox-read-front", "blackbox-dashboard")

#: launchd: `bootstrap` loads the file as it is NOW, `bootout` unloads, `print` answers for a loaded one.
_LAUNCHCTL = """#!/usr/bin/env bash
state=@STATE@; echo "launchctl $*" >>"$state/calls"
name="${2##*/}"
case "$1" in
    print) [ -e "$state/$name" ] || exit 113 ;;
    bootout) rm -f "$state/$name" ;;
    bootstrap) name="$(basename "$3" .plist)"; [ ! -e "$state/$name" ] && cp "$3" "$state/$name" ;;
    kickstart) name="${!#}"; [ -e "$state/${name##*/}" ] ;;
esac
"""
#: systemd's user manager: `restart` / `start` run the definition the last `daemon-reload` read.
_SYSTEMCTL = """#!/usr/bin/env bash
state=@STATE@; echo "systemctl $*" >>"$state/calls"
[ "$1" = --user ] || exit 3
shift; verb="$1"; name="${!#}"; units="$HOME/.config/systemd/user"
case "$verb" in
    daemon-reload) rm -rf "$state/read"; mkdir "$state/read"; cp "$units"/*.service "$state/read/" 2>/dev/null ;;
    is-active) [ -e "$state/$name" ] ;;
    is-enabled) [ -e "$units/$name.service" ] ;;
    restart) cp "$state/read/$name.service" "$state/$name" ;;
    start) [ -e "$state/$name" ] || cp "$state/read/$name.service" "$state/$name" ;;
    stop | disable) rm -f "$state/$name" ;;
esac
"""
#: The installed hermes: it records its arguments and what this run's node settings look like to it.
_HERMES = """#!/usr/bin/env bash
echo "$* node=${BLACKBOX_DKG_HOME-restored}" >>@STATE@/hermes
[ "$3" = recompile ] && exit "${RECOMPILE_EXIT:-0}"
exit 0
"""


class Machine:
    """A Mac or a Linux desktop with Blackbox installed and running in ~/agent-blackbox."""

    def __init__(self, tmp_path: Path, system: str) -> None:
        self.paths, self.system, self.state = _sandbox(tmp_path), system, tmp_path / "manager"
        self.state.mkdir()
        home = self.paths["home"]
        self.node = self.paths["root"] / ".dkg"
        self.node.mkdir(parents=True)
        (self.node / "config.json").write_text('{"name": "mine", "apiPort": 9320}\n', encoding="utf-8")
        self.folder = home / ("Library/LaunchAgents" if system == "Darwin" else ".config/systemd/user")
        self.folder.mkdir(parents=True)
        self.names = LABELS if system == "Darwin" else UNITS
        for name in self.names:
            self.file(name).write_text(self.definition(self.node), encoding="utf-8")
            (self.state / name).write_text(self.definition(self.node), encoding="utf-8")
        (home / ".local" / "bin").mkdir(parents=True)
        self._tool(home / ".local" / "bin" / "hermes", _HERMES)
        self._tool(self.paths["bin"] / ("launchctl" if system == "Darwin" else "systemctl"),
                   _LAUNCHCTL if system == "Darwin" else _SYSTEMCTL)
        self._tool(self.paths["bin"] / "uname", f"#!/bin/sh\necho {system}\n")
        for tool in ("bash", "basename"):
            (self.paths["bin"] / tool).symlink_to(next(p for p in (Path("/bin") / tool, Path("/usr/bin") / tool) if p.exists()))

    def _tool(self, path: Path, text: str) -> None:
        path.write_text(text.replace("@STATE@", shlex.quote(str(self.state))), encoding="utf-8")
        path.chmod(0o755)

    def file(self, name: str) -> Path:
        return self.folder / f"{name}{'.plist' if self.system == 'Darwin' else '.service'}"

    def definition(self, node: Path) -> str:
        return (f"<dict>\n    <key>DKG_HOME</key><string>{node}</string>\n</dict>\n" if self.system == "Darwin"
                else f"[Service]\nEnvironment=DKG_HOME={node}\n")

    def loaded(self) -> dict[str, str]:
        return {name: (self.state / name).read_text(encoding="utf-8") if (self.state / name).exists() else "stopped"
                for name in self.names}

    def fail(self, body: str, **settings: str):
        """One run that records the machine, does *body* and fails its final check."""
        functions = "\n".join(_function(name) for name in (
            "blackbox_dkg_supervisor", "blackbox_dkg_control", "blackbox_dashboard_supervisor", "blackbox_dashboard_control",
            "blackbox_dashboard_pids", "stop_blackbox_dashboard", "stop_dashboard_and_wait", "can_write_system_units",
            "blackbox_launchd_wait_gone", "blackbox_launchd_reload"))
        exported = "\n".join(f"export {name}={shlex.quote(value)}" for name, value in settings.items())
        return _run(self.paths, f"""
{_assignment("BLACKBOX_DASHBOARD_LAUNCHD_LABEL")}
BLACKBOX_LAUNCHD_GONE_TRIES=1
BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS=1
sleep() {{ :; }}
{functions}
{exported}
# A node answers on the port of the folder its service is loaded with, and only while that folder is there.
blackbox_dkg_answers() {{
    local folder
    folder="$(sed -nE -e 's/^Environment=DKG_HOME=//p' -e 's/.*<string>(.*)<.string>.*/\\1/p' {shlex.quote(str(self.state))}/{self.names[0]} 2>/dev/null)"
    [ -n "$folder" ] && grep -q ": ${{BLACKBOX_DKG_DAEMON_URL##*:}}}}" "$folder/config.json" 2>/dev/null
}}
blackbox_has_dkg_state() {{ [ -f "$BLACKBOX_DKG_HOME/config.json" ]; }}
{body}
""")

    def hermes(self) -> list[str]:
        log = self.state / "hermes"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@pytest.fixture(params=["Darwin", "Linux"])
def machine(request, tmp_path: Path) -> Machine:
    return Machine(tmp_path, request.param)


def _second_node(machine: Machine) -> str:
    """What the measured run did: a node in Blackbox's home on 9321, every service moved to it, then the last check failed."""
    definition = shlex.quote(machine.definition(machine.paths["hermes"] / "blackbox/node/.dkg"))
    load = "blackbox_launchd_reload" if machine.system == "Darwin" else "systemctl --user daemon-reload; systemctl --user restart"
    moves = "\n".join(f"printf '%s\\n' {definition} >{shlex.quote(str(machine.file(name)))}; {load} {name}" for name in machine.names)
    return f"""
BLACKBOX_DKG_HOME="$BLACKBOX_HOME/node/.dkg"
export BLACKBOX_DKG_HOME
BLACKBOX_DKG_DAEMON_URL=http://127.0.0.1:9321
install_record_begin
mkdir -p "$BLACKBOX_DKG_HOME" "$(dirname "$BLACKBOX_DKG_BIN")"
echo '{{"apiPort": 9321}}' >"$BLACKBOX_DKG_HOME/config.json"
touch "$BLACKBOX_DKG_BIN"; chmod +x "$BLACKBOX_DKG_BIN"
{moves}
false
"""


def test_every_service_that_ran_before_runs_again_on_its_own_node(machine: Machine) -> None:
    before = machine.loaded()

    result = machine.fail(_second_node(machine))

    assert result.returncode != 0
    assert machine.loaded() == before, result.stdout + result.stderr
    assert "answers again at http://127.0.0.1:9320" in result.stdout, result.stdout + result.stderr
    calls = machine.paths["home"] / "calls"
    assert "dkg start" not in (calls.read_text(encoding="utf-8") if calls.exists() else ""), "started this run's own node"


def test_the_rules_are_compiled_again_on_the_restored_settings_once_the_node_answers(machine: Machine) -> None:
    result = machine.fail(_second_node(machine))

    assert machine.hermes() == ["blackbox read-front recompile --wait 1 node=restored"], result.stdout + result.stderr
    assert "Lookups in the threat graph answer again." in result.stdout


def test_an_older_blackbox_compiles_them_with_its_sync(machine: Machine) -> None:
    machine.fail(_second_node(machine), RECOMPILE_EXIT="2")

    assert [line.split(" node=")[0] for line in machine.hermes()][1:] == ["blackbox sync"]


def test_lookups_that_do_not_come_back_are_said_with_what_to_do(machine: Machine) -> None:
    result = machine.fail(_second_node(machine), RECOMPILE_EXIT="1")

    assert "warn: Lookups in the threat graph do not answer yet" in result.stdout and "blackbox sync" in result.stdout
    assert "answer again." not in result.stdout.replace("answers again", "")


def test_a_node_that_does_not_come_back_is_said_never_ok(machine: Machine) -> None:
    result = machine.fail(_second_node(machine).replace("false\n", f"rm {shlex.quote(str(machine.node))}/config.json\nfalse\n"))

    assert "warn: The DKG node that ran before does not answer" in result.stdout, result.stdout + result.stderr
    assert "answers again" not in result.stdout and machine.hermes() == []


def test_a_service_the_person_had_stopped_stays_stopped(machine: Machine) -> None:
    for name in machine.names:
        (machine.state / name).unlink()

    machine.fail("install_record_begin\nfalse\n")

    assert set(machine.loaded().values()) == {"stopped"}
    assert machine.hermes() == []


def test_a_machine_without_blackbox_waits_for_nothing(tmp_path: Path) -> None:
    result = _run(_sandbox(tmp_path), "install_record_begin\nfalse\n")

    assert "Waiting for the DKG node" not in result.stdout and "Checked: the Blackbox program and your settings are as they were before this attempt." in result.stdout
