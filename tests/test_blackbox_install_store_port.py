"""The installer leaves the node's store on its listed port, or says it could not.

On Linux a rewritten unit does not restart a running node, so an update has to check and restart it
(``confirm_dkg_store_port``). A Blazegraph container is moved by its own script while the node is
stopped. The node, its service, that script and the waits are stand-ins; the check is the plugin's tool.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "blackbox-install.sh"
FUNCTIONS = ("blackbox_store_port_tool", "store_port_state", "move_blazegraph", "confirm_dkg_store_port")
OLD, NEW = "http://127.0.0.1:9999/bigdata/namespace/n/sparql", "http://127.0.0.1:10080/bigdata/namespace/n/sparql"


def _function(name: str) -> str:
    text = INSTALLER.read_text(encoding="utf-8")
    start = text.index(f"\n{name}() {{\n") + 1
    return text[start:text.index("\n}\n", start) + 3]


def _oxigraph(port: int) -> dict:
    return {"backend": "oxigraph-server", "options": {"port": port}}


def _blazegraph(url: str, managed: bool = True) -> dict:
    return {"backend": "blazegraph", "options": {"url": url, "managedByDkg": managed}}


def _run(tmp_path: Path, store: dict, *, after: dict | None = None, ready: str = "true", answers: str = "true") -> list[str]:
    """What the installer did and said, in order. *after*: the store once the node restarted or the container moved."""
    home = tmp_path / "dkg"
    home.mkdir()
    (home / "blackbox-store-port.cjs").write_text("", encoding="utf-8")
    config = home / "config.json"
    config.write_text(json.dumps({"store": store}), encoding="utf-8")
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    (tmp_path / "venv" / "bin" / "python").symlink_to(sys.executable)
    put = {name: shlex.quote(json.dumps({"store": value})) for name, value in (("old", store), ("new", after or store))}
    moves = "restart" if store["backend"] == "oxigraph-server" else "move"
    script = f"""
set -euo pipefail
VENV_DIR='{tmp_path}/venv' REPO_DIR='{ROOT}' BLACKBOX_DKG_HOME='{home}' DKG_READY={ready} BLACKBOX_DKG_CLI_DIR=cli
BLACKBOX_INSTALL_INCOMPLETE=false BLACKBOX_THREAT_GRAPH_INCOMPLETE=false BLACKBOX_DKG_STORE_NAMESPACE=n
BLACKBOX_DKG_SELECTED_STORE_BACKEND='{store["backend"]}'
put() {{ [ "$1" != {moves} ] || printf '%s' {put["new"]} >"$BLACKBOX_DKG_HOME/config.json"
         [ "$1 {moves}" != "back move" ] || printf '%s' {put["old"]} >"$BLACKBOX_DKG_HOME/config.json"; }}
step() {{ :; }}; ok() {{ echo "ok"; }}; warn() {{ echo "warn: $*"; }}
blackbox_helper() {{ echo "$1"; }}
node() {{ echo "$1 $2"; put "$2"; }}
blackbox_dkg_control() {{ echo "node $1"; put "$1"; }}
wait_for_blackbox_dkg_runtime() {{ {answers}; }}
prepare_blackbox_dkg_runtime_fingerprint() {{ :; }}
record_blackbox_dkg_runtime_fingerprint() {{ echo recorded; }}
{"".join(map(_function, FUNCTIONS))}
confirm_dkg_store_port
echo "incomplete $BLACKBOX_INSTALL_INCOMPLETE"
"""
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, check=True)
    return (done.stderr + done.stdout).splitlines()


MOVE, BACK = "blackbox-blazegraph-move.mjs move", "blackbox-blazegraph-move.mjs back"


def test_a_node_still_on_its_old_port_is_restarted_once_and_recorded(tmp_path):
    assert _run(tmp_path, _oxigraph(7879), after=_oxigraph(10080)) == ["node restart", "recorded", "ok", "incomplete false"]


def test_a_node_already_on_its_port_is_not_restarted(tmp_path):
    assert _run(tmp_path, _oxigraph(10080)) == ["recorded", "ok", "incomplete false"]


def test_a_store_that_did_not_move_leaves_the_install_incomplete(tmp_path):
    did = _run(tmp_path, _oxigraph(7879))
    assert "STILL on its old port" in did[-2] and did[-1] == "incomplete true" and "ok" not in did


def test_a_node_that_does_not_answer_after_the_move_is_never_called_done(tmp_path):
    did = _run(tmp_path, _oxigraph(7879), after=_oxigraph(10080), answers="false")
    assert "did not answer" in did[-2] and did[-1] == "incomplete true" and "ok" not in did


def test_without_a_node_it_does_nothing(tmp_path):
    assert _run(tmp_path, _oxigraph(7879), ready="false") == ["incomplete false"]


def test_a_store_the_person_runs_is_never_called_done(tmp_path):
    did = _run(tmp_path, _blazegraph(OLD, managed=False))
    assert "a store you run yourself" in did[0] and did[1:] == ["incomplete false"]


def test_a_blazegraph_container_moves_while_the_node_is_stopped(tmp_path):
    assert _run(tmp_path, _blazegraph(OLD), after=_blazegraph(NEW)) == \
        ["node stop", MOVE, "node start", "recorded", "ok", "incomplete false"]


def test_a_node_that_does_not_answer_on_the_new_port_gets_its_old_container_back(tmp_path):
    did = _run(tmp_path, _blazegraph(OLD), after=_blazegraph(NEW), answers="false")
    assert did[:6] == ["node stop", MOVE, "node start", "node stop", BACK, "node start"]
    assert "STILL on its old port" in did[6] and did[7:] == ["incomplete true"]


def test_a_failed_install_puts_the_container_back_before_the_config_and_a_kept_one_removes_it_last():
    rollback, text = _function("rollback_install"), INSTALLER.read_text(encoding="utf-8")
    assert rollback.index("move_blazegraph back") < rollback.index("rollback_docker_store") < rollback.index("rollback_files")
    assert text.index("\n    install_record_commit\n") < text.index("\n    move_blazegraph done")


@pytest.mark.parametrize("answered_at_the_start", [True, False])
def test_a_rollback_never_removes_a_store_that_may_have_been_there_before(tmp_path, answered_at_the_start):
    """Docker did not answer when the run began and was opened by it: what is in it is not this run's."""
    record = tmp_path / "record"
    record.mkdir()
    if answered_at_the_start:
        (record / "docker-before").write_text("volume dkg-blazegraph-n-data\n", encoding="utf-8")
    script = f"""
INSTALL_RECORD_DIR='{record}'
docker_answers() {{ :; }}; docker() {{ echo "docker $*"; }}
blackbox_store_docker_objects() {{ printf '%s\\n' "volume dkg-blazegraph-n-data" "container dkg-blazegraph-new"; }}
{_function("rollback_docker_store").replace(">/dev/null 2>&1", "")}
rollback_docker_store
"""
    asked = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, check=True).stdout
    assert asked == ("docker rm -f dkg-blazegraph-new\n" if answered_at_the_start else "")


def _docker_before_lines() -> str:
    """The installer's own lines that write what was in Docker (in ``install_record_begin``)."""
    text = _function("install_record_begin")
    start = text.index("    local docker_before\n")
    return text[start:text.index("\n    fi\n", start) + 7]


@pytest.mark.parametrize("fails", ["info", "ps", "volume", ""])
def test_what_was_in_docker_is_written_only_when_docker_listed_both(tmp_path, fails):
    """Review 2026-12-18 point 6: a list without the volumes let a rollback remove an existing store's."""
    script = f"""
set -euo pipefail
BLACKBOX_STORE_CONTAINER_PREFIX=dkg-blazegraph BLACKBOX_DOCKER_PROBE_SECONDS=5 INSTALL_RECORD_DIR='{tmp_path}'
run_with_timeout() {{ shift; "$@"; }}
docker() {{ [ "$1" != '{fails}' ] || return 1
    case "$1" in ps) echo dkg-blazegraph-n ;; volume) echo dkg-blazegraph-n-data ;; esac; }}
{_function("docker_answers")}{_function("blackbox_store_docker_objects")}
write() {{
{_docker_before_lines()}
}}
write
"""
    subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, check=True)
    before = tmp_path / "docker-before"
    if fails:
        assert not before.exists()
    else:
        assert before.read_text(encoding="utf-8").split("\n")[:2] == ["container dkg-blazegraph-n", "volume dkg-blazegraph-n-data"]


def test_the_move_is_named_after_this_run(tmp_path):
    assert 'BLACKBOX_STORE_MOVE_RUN="${INSTALL_RECORD_DIR:-}" node' in _function("move_blazegraph")


@pytest.mark.parametrize("home", ["/Users/a/dkg", "/Users/a b/it's/dkg"])
def test_the_start_command_a_person_copies_runs_as_printed(home):
    line = next(line.strip() for line in INSTALLER.read_text(encoding="utf-8").splitlines()
                if line.strip().startswith("printf '    NODE_OPTIONS=%q"))
    options = f'--max-old-space-size=1 --require="{home}/p.cjs"'
    printed = subprocess.run(["bash", "-c", line], env={"BLACKBOX_DKG_NODE_OPTIONS": options, "BLACKBOX_DKG_HOME": home,
                                                        "BLACKBOX_DKG_BIN": "/bin/echo", "PATH": "/usr/bin:/bin"},
                             capture_output=True, text=True, check=True, timeout=60).stdout
    command = printed.replace("/bin/echo start && blackbox dashboard", """/bin/sh -c 'printf "%s|%s" "$NODE_OPTIONS" "$DKG_HOME"'""")
    assert subprocess.run(["bash", "-c", command], capture_output=True, text=True, check=True, timeout=60).stdout == f"{options}|{home}"


@pytest.mark.parametrize("name", FUNCTIONS)
def test_both_copies_of_the_installer_carry_it(name):
    assert _function(name) in (ROOT / "plugins" / "blackbox" / "setup" / "blackbox-install.sh").read_text(encoding="utf-8")
