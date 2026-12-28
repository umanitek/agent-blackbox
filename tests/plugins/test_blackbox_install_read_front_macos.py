"""The macOS installer registers the store read front and puts it in service only once it proves it
serves this node (BB-040, macOS part; scripts/blackbox-install.sh ``register_read_front_service``).

The front is a query-only relay every reader asks instead of the node's store (DEC-140). Once its
record is written there is no fallback to the store, so the installer writes it only after the front
answered a fresh nonce with the node's proof. A front that never comes up leaves readers asking the
store as before (fail-open). The function runs for real here, with ``launchctl`` and ``uname``
stubbed and a local HTTP server standing in for the front; nothing reaches the person's launchd.

Red on the base d3479619cc: the installer had no such step (BB-040 open). The upgrade-edge and
rollback tests are review follow-ups.

BB-045: the front ran with the install root as its working folder and nothing else, so the root came
first on its import path and a json.py or a package folder planted there ran inside the front. The test
venv stands the install in with a folder mapping the names the editable finder maps (the packages and
root modules it installed), never the root itself. Red on 1ba0c0741f.

BBD-025: the front and its proof now start through the recorded hermes (``blackbox read-front serve`` /
``prove``), as the dashboard does, so they run in every engine layout
(test_blackbox_install_read_front_layouts.py starts the registered command in each). The test venv's
hermes runs Hermes' own entry with the same mapping; no working folder reaches its import path.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import plistlib
import shlex
import socket
import subprocess
import sys
import threading
import tomllib
import urllib.parse
from pathlib import Path

import pytest

from plugins.blackbox.kernel.store import identity
from tests.waiting import wait_until

REPO = Path(__file__).resolve().parents[2]
TEXT = (REPO / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8")
LABEL = "ai.umanitek.blackbox-read-front"


def _function(name: str) -> str:
    """The text of one installer function, skipping `}` lines inside its heredocs."""
    lines = TEXT[TEXT.index(f"\n{name}() {{\n") + 1:].splitlines(keepends=True)
    heredoc_end = None
    for index, line in enumerate(lines):
        if heredoc_end is not None:
            heredoc_end = None if line.strip() == heredoc_end else heredoc_end
        elif "<<'" in line or "<<FRONTPLIST" in line:
            heredoc_end = line.split("<<", 1)[1].strip().strip("'").split()[0]
        elif line == "}\n":
            return "".join(lines[:index + 1])
    raise AssertionError(f"{name}() has no end")


def _assignment(name: str) -> str:
    return next(line for line in TEXT.splitlines() if line.startswith(f"{name}="))


def _mapped() -> list[str]:
    """What the editable install's finder maps: pyproject.toml's packages.find tops and the root's
    own modules (setup.py derives those from the tree); never the root folder itself."""
    found = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["packages"]["find"]
    tops = {name.split(".")[0] for name in found["include"]}
    return sorted(name for name in tops if (REPO / name).is_dir()) + sorted(path.name for path in REPO.glob("*.py") if path.name != "setup.py")


_MAPPED = _mapped()


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _venv_python(venv: Path, site: Path) -> None:
    """Writes *venv*'s python: this interpreter, with *site* mapping the root's packages as the
    editable install's finder does, never the root itself (BB-045: the front and its proof start
    with ``-P``, so a working folder never stands in for the install).
    WHY a wrapper, not a link: a linked venv python loses its packages (a venv is found next to the link)."""
    site.mkdir()
    for name in _MAPPED:
        (site / name).symlink_to(REPO / name)
    (venv / "bin" / "python").write_text(f'#!/bin/sh\nPYTHONPATH={shlex.quote(str(site))} exec {shlex.quote(sys.executable)} "$@"\n',
                                         encoding="utf-8")
    (venv / "bin" / "python").chmod(0o755)
    # The recorded hermes (BBD-025): Hermes' own entry over the same mapping, started as its launcher does (-P).
    entry = "import sys; sys.argv[0] = 'hermes'; from hermes_cli.main import main; sys.exit(main())"
    (venv / "bin" / "hermes").write_text(f'#!/bin/sh\nPYTHONPATH={shlex.quote(str(site))} exec {shlex.quote(sys.executable)} -P -c '
                                         f'{shlex.quote(entry)} "$@"\n', encoding="utf-8")
    (venv / "bin" / "hermes").chmod(0o755)


@pytest.fixture
def setup(tmp_path):
    """A home, a Blackbox home, a node home with its token, stub launchctl/uname, a venv whose python
    is this interpreter; returns the paths and the launchctl call log."""
    home, bb, dkg, bin_dir, venv = (tmp_path / name for name in ("home", "bb", "dkg", "bin", "venv"))
    for folder in (home, dkg, bin_dir, venv / "bin"):
        folder.mkdir(parents=True)
    bb.mkdir(mode=0o700)
    (dkg / identity.TOKEN_FILE).write_text("node-token-for-the-test\n", encoding="utf-8")
    _venv_python(venv, tmp_path / "site")
    calls = tmp_path / "launchctl-calls"
    (bin_dir / "launchctl").write_text(f'#!/bin/sh\necho "$*" >>{shlex.quote(str(calls))}\n'
                                       '[ "$1" = print ] && exit 113\nexit 0\n', encoding="utf-8")
    (bin_dir / "uname").write_text('#!/bin/sh\necho "${FAKE_UNAME:-Darwin}"\n', encoding="utf-8")
    for tool in ("launchctl", "uname"):
        (bin_dir / tool).chmod(0o755)
    return {"home": home, "bb": bb, "dkg": dkg, "bin": bin_dir, "venv": venv, "calls": calls, "tmp": tmp_path}


def _run(setup, port: int, uname: str = "Darwin", cwd=None) -> subprocess.CompletedProcess:
    script = f"""
ok() {{ echo "OK $*"; }}
warn() {{ echo "WARN $*"; }}
blackbox_launchd_wait_gone() {{ :; }}
blackbox_pycache() {{ echo {shlex.quote(str(setup['tmp'] / 'pycache'))}; }}
{_function("xml_escape")}
{_function("blackbox_launchd_reload")}
{_function("shell_quoted")}
{_function("entry_check_command")}
{_function("write_service_launcher")}
{_assignment("BLACKBOX_READ_FRONT_LAUNCHD_LABEL")}
BLACKBOX_READ_FRONT_PORT={port}
BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS=3
HOME={shlex.quote(str(setup['home']))}
HERMES_HOME={shlex.quote(str(setup['tmp'] / 'hermes'))}
BLACKBOX_HOME={shlex.quote(str(setup['bb']))}
BLACKBOX_DKG_HOME={shlex.quote(str(setup['dkg']))}
VENV_DIR={shlex.quote(str(setup['venv']))}
HERMES_BIN={shlex.quote(str(setup['venv'] / 'bin' / 'hermes'))}
REPO_DIR={shlex.quote(str(REPO))}
{_function("register_read_front_service")}
register_read_front_service
"""
    path = setup["tmp"] / "under-test.sh"
    path.write_text(script, encoding="utf-8")
    env = {"PATH": f"{setup['bin']}:/usr/bin:/bin", "FAKE_UNAME": uname, "HOME": str(setup["home"])}
    return subprocess.run(["bash", str(path)], capture_output=True, text=True, timeout=120, env=env, check=False, cwd=cwd)


def _front(dkg: Path, port: int, proves: bool):
    """A local stand-in for the front: answers /health?nonce=… with the node's proof (or a wrong one)."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            nonce = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("nonce", [""])[0]
            proof = identity.node_proof(dkg, nonce) if proves else hmac.new(b"other", nonce.encode(), hashlib.sha256).hexdigest()
            body = json.dumps({"proof": proof}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _record(setup) -> dict:
    path = setup["bb"] / "store-read-front.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def test_a_front_that_proves_it_serves_this_node_is_registered_and_put_in_service(setup):
    port = _free_port()
    server = _front(setup["dkg"], port, proves=True)
    try:
        result = _run(setup, port)
    finally:
        server.shutdown()
    assert "OK store read front registered and in service" in result.stdout, result.stdout + result.stderr
    assert _record(setup) == {"port": port}   # same user as the node on macOS: no node_uid
    assert (setup["bb"] / "store-read-front.expected").exists()
    plist = (setup["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").read_text(encoding="utf-8")
    assert ("<string>blackbox</string><string>read-front</string><string>serve</string>"
            f"<string>{port}</string>") in plist   # through the recorded hermes, as the dashboard (BBD-025)
    assert "WorkingDirectory" not in plist
    assert f"bootstrap gui/{os.getuid()}" in setup["calls"].read_text(encoding="utf-8")


@pytest.mark.parametrize("proves", [False, None], ids=["wrong-proof", "nothing-answers"])
def test_a_front_that_does_not_prove_itself_is_never_put_in_service(setup, proves):
    """Fail-open: readers keep asking the store as before; the person is told."""
    port = _free_port()
    server = _front(setup["dkg"], port, proves=proves) if proves is not None else None
    try:
        result = _run(setup, port)
    finally:
        if server:
            server.shutdown()
    assert "WARN store read front registered but not proven yet" in result.stdout, result.stdout + result.stderr
    assert _record(setup) == {} and not (setup["bb"] / "store-read-front.expected").exists()


def test_on_another_os_the_macos_step_changes_nothing(setup):
    # Linux registers its own unit (test_blackbox_install_read_front_linux.py); any other OS: nothing.
    result = _run(setup, _free_port(), uname="FreeBSD")
    assert result.returncode == 0 and result.stdout == ""
    assert not (setup["home"] / "Library").exists() and not setup["calls"].exists() and _record(setup) == {}


def test_the_installer_rolls_back_and_uninstalls_the_front_like_its_other_services():
    from plugins.blackbox.setup import uninstall
    assert LABEL in _assignment("BLACKBOX_LAUNCHD_LABELS") and LABEL in uninstall.LAUNCHD_LABELS
    assert (REPO / "scripts" / "blackbox-install.sh").read_bytes() == (REPO / "plugins/blackbox/setup/blackbox-install.sh").read_bytes()


def test_an_update_whose_front_does_not_prove_itself_keeps_the_earlier_front_in_service(setup):
    """Once a front is in service readers never fall back to the store (DEC-140): an update whose new
    front is slow to start keeps the record and says the lookups alarm, never that they ask the store."""
    port = _free_port()
    record = setup["bb"] / "store-read-front.json"
    record.write_text(json.dumps({"port": port}), encoding="utf-8")
    record.chmod(0o600)
    result = _run(setup, port)
    assert "WARN store read front not proven after this update; it stays in service" in result.stdout, result.stdout
    assert "keep asking the node's store" not in result.stdout
    assert json.loads(record.read_text(encoding="utf-8")) == {"port": port}


def test_a_rollback_after_the_step_takes_the_front_and_its_record_away(tmp_path):
    """The step runs inside the real install record; a later failure rolls back: the LaunchAgent is
    booted out and its plist, the front's record and its mark are gone."""
    from tests.test_blackbox_install_all_or_nothing import _run as run_recorded, _sandbox

    paths = _sandbox(tmp_path)
    calls = paths["service_calls"]
    for tool, text in (("launchctl", f'echo "launchctl $*" >>{shlex.quote(str(calls))}\n[ "$1" = print ] && exit 113\nexit 0\n'),
                       ("uname", "echo Darwin\n")):
        (paths["bin"] / tool).write_text("#!/bin/sh\n" + text, encoding="utf-8")
        (paths["bin"] / tool).chmod(0o755)
    (paths["bin"] / "mv").symlink_to("/bin/mv")
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    _venv_python(venv, tmp_path / "site")
    dkg = paths["root"] / ".dkg"
    dkg.mkdir(parents=True)
    (dkg / identity.TOKEN_FILE).write_text("node-token-for-the-test\n", encoding="utf-8")
    port = _free_port()
    server = _front(dkg, port, proves=True)
    body = f"""
blackbox_launchd_wait_gone() {{ :; }}
blackbox_pycache() {{ echo {shlex.quote(str(tmp_path / 'pycache'))}; }}
{_function("xml_escape")}
{_function("blackbox_launchd_reload")}
{_function("shell_quoted")}
{_function("entry_check_command")}
{_function("write_service_launcher")}
{_function("register_read_front_service")}
{_assignment("BLACKBOX_READ_FRONT_LAUNCHD_LABEL")}
{_assignment("BLACKBOX_DASHBOARD_LAUNCHD_LABEL")}
BLACKBOX_READ_FRONT_PORT={port}
BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS=3
VENV_DIR={shlex.quote(str(venv))}
HERMES_BIN={shlex.quote(str(venv / 'bin' / 'hermes'))}
REPO_DIR={shlex.quote(str(REPO))}
BLACKBOX_PLUGIN_DIR={shlex.quote(str(REPO / "plugins" / "blackbox"))}
mkdir -p "$BLACKBOX_HOME" && chmod 700 "$BLACKBOX_HOME"
install_record_begin
register_read_front_service
test -f "$BLACKBOX_HOME/store-read-front.json" && echo FRONT-IN-SERVICE
false   # a later step fails (set -e): the install rolls back
"""
    try:
        result = run_recorded(paths, body)
    finally:
        server.shutdown()
    bb = paths["hermes"] / "blackbox"
    assert "FRONT-IN-SERVICE" in result.stdout, result.stdout + result.stderr
    assert result.returncode != 0 and "Checked: the Blackbox program and your settings are as they were before this attempt." in result.stdout, result.stdout
    assert not (paths["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").exists()
    assert not (bb / "store-read-front.json").exists() and not (bb / "store-read-front.expected").exists()
    assert f"bootout gui/{os.getuid()}/{LABEL}" in calls.read_text(encoding="utf-8")


def _plist(setup) -> dict:
    with (setup["home"] / "Library" / "LaunchAgents" / f"{LABEL}.plist").open("rb") as handle:
        return plistlib.load(handle)


def _listening(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) == 0


def _planted_root(setup) -> tuple[Path, list[Path]]:
    """An install root holding a planted module and a planted package folder, each leaving a mark."""
    root = setup["tmp"] / "planted-root"
    marks = [setup["tmp"] / "ran-json", setup["tmp"] / "ran-logging"]
    (root / "logging").mkdir(parents=True)
    for target, mark in zip((root / "json.py", root / "logging" / "__init__.py"), marks):
        target.write_text(f"open({str(mark)!r}, 'w').close()\nraise SystemExit(3)\n", encoding="utf-8")
    return root, marks


def test_the_front_starts_without_running_code_planted_in_its_working_folder(setup):
    """BB-045: the plist's own command, run from a root holding a planted json.py and logging/, starts the front and
    runs neither; the module started from that root without -P runs them (the control, LES-165)."""
    port = _free_port()
    server = _front(setup["dkg"], port, proves=True)
    try:
        _run(setup, port)
    finally:
        server.shutdown()
        server.server_close()
    job = _plist(setup)
    command, env = job["ProgramArguments"], {**job["EnvironmentVariables"], "PATH": "/usr/bin:/bin", "HOME": str(setup["home"])}
    root, marks = _planted_root(setup)
    control = subprocess.run([str(setup["venv"] / "bin" / "python"), "-m", "plugins.blackbox.sync.read_front", str(port)],
                             cwd=root, env=env, capture_output=True, timeout=60, check=False)
    assert any(mark.exists() for mark in marks), f"control: the planted code did not run ({control.returncode})"
    for mark in marks:
        mark.unlink(missing_ok=True)
    front = subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        wait_until(lambda: _listening(port) or front.poll() is not None, timeout=60, what="the front to listen")
        assert front.poll() is None, front.stderr.read().decode(errors="replace")
    finally:
        front.terminate()
        front.wait(timeout=30)
    assert not [mark.name for mark in marks if mark.exists()], "code planted in the root ran inside the front"


def test_the_installer_proves_the_front_without_its_working_folder_on_the_import_path(setup):
    """BB-045: the proof step, run by an installer whose working folder holds a planted json.py and logging/, proves
    the front and puts it in service without running either."""
    port = _free_port()
    root, marks = _planted_root(setup)
    server = _front(setup["dkg"], port, proves=True)
    try:
        result = _run(setup, port, cwd=root)
    finally:
        server.shutdown()
        server.server_close()
    assert "OK store read front registered and in service" in result.stdout, result.stdout + result.stderr
    assert not [mark.name for mark in marks if mark.exists()], "code planted where the installer ran ran in the proof"
