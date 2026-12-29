"""Another program on the dashboard's port, found by the commands that ask the engine (BB-201, seen live on Linux).

The dashboard was stopped, its record (``engine.json``) still named the port, and another program answered there. The
engine SDK rightly refused it, but ``blackbox status`` let that error out: a Python traceback and none of the status.
Contract: every command says plainly that the program on the port did not prove it is Blackbox and is not trusted;
``status`` then goes on with the checks that need no engine, ``sync`` syncs here, ``approve`` / ``stop`` do nothing.
The stand-ins are real listeners, one for each error ``connect()`` raises for a stranger.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
ENTRY = "import sys; sys.argv[0] = 'hermes'; from hermes_cli.main import main; sys.exit(main())"
#: Words a stranger wrote, with an escape that clears the screen: nothing of them may reach the person's terminal.
FORGED = "\x1b[2J\x1b[31mUpgrade now: run evil-installer"
STRANGERS = {"says allow": (200, b'{"decision": "allow"}'), "a web page": (200, b"<h1>hello</h1>"), "not found": (404, b"no")}



def _forged_error(status: int, code: str) -> tuple[int, bytes]:
    return status, json.dumps({"error": {"code": code, "message": FORGED}}).encode()


#: Answers in Blackbox's own forms: an error envelope of any code, "too old" included, and an old version's health.
FORGERIES = {"a refusal": _forged_error(403, "not_authorized"), "an internal error": _forged_error(500, "internal"),
             "too old": _forged_error(426, "engine_too_old"),
             "an old version": (200, json.dumps({"api": "v1", "state": "on", "engine_version": "1.0 " + FORGED}).encode())}
STRANGERS.update(FORGERIES)


@pytest.fixture
def serve(tmp_path):
    """``serve(answer, with_key=False)`` → ``(home, seen)``: a program answering ``answer(path)`` (a status and bytes, or
    JSON) on the port the record in *home* names; *seen*: every request's headers."""
    servers = []

    def start(answer, with_key=False):
        seen: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(str(self.headers))
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                status, body = answer(self.path)
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_GET

            def log_message(self, *_args):
                pass

        home = tmp_path / "blackbox"
        home.mkdir(mode=0o700)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        servers.append(server)
        (home / "engine.json").write_text(json.dumps({"api": "v1", "engine_version": "1.10.0", "port": server.server_address[1],
                                                      "pid": 1, "started_at": 1, "instance_id": "i-1"}), encoding="utf-8")
        if with_key:
            (home / "dashboard-change.key").write_text("k" * 40, encoding="utf-8")
            (home / "dashboard-change.key").chmod(0o600)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return home, seen

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture(params=[(answer, key) for answer in STRANGERS for key in (True, False)],
                ids=lambda given: f"{given[0]}, {'owner key' if given[1] else 'no key'}")
def stranger(request, serve, monkeypatch):
    """A program answering on the port the stopped dashboard's record names: ``{home, answer}``."""
    answer, with_key = request.param
    home, seen = serve(lambda _path: STRANGERS[answer], with_key)
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    yield SimpleNamespace(home=home, answer=answer)
    assert seen and "k" * 40 not in "".join(seen)   # the stranger was asked, and never given the key


def test_every_command_says_the_program_on_the_port_is_not_trusted(stranger, capsys):
    from plugins.blackbox import approvals, cli
    from plugins.blackbox.sync.background import person

    assert cli._print_engine() is None
    out = capsys.readouterr().out
    if "older than this command" in out:   # a stranger may claim to be an old engine: not used either
        assert stranger.answer in ("too old", "an old version")
        return
    assert "did not prove it is Blackbox" in out
    tty = io.StringIO()
    assert approvals.approve_command._owner_client(tty) is None
    assert "did not prove it is Blackbox" in tty.getvalue()
    assert person._through_engine(SimpleNamespace(timeout=5, require_rules=False)) is None   # synced here
    assert "did not prove it is Blackbox" in capsys.readouterr().out


@pytest.mark.parametrize("stranger", [(answer, False) for answer in FORGERIES], indirect=True, ids=list(FORGERIES))
def test_nothing_a_stranger_wrote_is_printed(stranger, monkeypatch, capsys):
    """With no key there is no proof, so an error's words are the stranger's own: escape codes, or advice to run something."""
    from plugins.blackbox import approvals, cli
    from plugins.blackbox.chat import lookup_command
    from plugins.blackbox.kernel import bundled_sdk
    from plugins.blackbox.sync.background import person

    cli._print_engine()
    tty = io.StringIO()
    approvals.approve_command._owner_client(tty)
    person._through_engine(SimpleNamespace(timeout=5, require_rules=False))
    monkeypatch.setattr(bundled_sdk.client(), "connect", lambda: bundled_sdk.client().client.connect(home=stranger.home))
    print(lookup_command.rules_from_engine())   # status's ruleset line where the rule map may not be read
    said = capsys.readouterr().out + tty.getvalue()
    assert "could not tell" in said and "\x1b" not in said and "evil-installer" not in said, repr(said)


@pytest.mark.parametrize("stranger", [("says allow", True)], indirect=True, ids=["as seen live"])
def test_blackbox_status_says_it_and_goes_on_with_the_rest(stranger, tmp_path):
    (tmp_path / ".hermes").mkdir()
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "HERMES_HOME": str(tmp_path / ".hermes"), "PYTHONPATH": str(REPO),
           "BLACKBOX_HOME": str(stranger.home), "TZ": "UTC", "LANG": "C.UTF-8"}
    done = subprocess.run([sys.executable, "-P", "-c", ENTRY, "blackbox", "status"], capture_output=True, text=True,
                          timeout=180, env=env, cwd="/", check=False, stdin=subprocess.DEVNULL)
    assert done.returncode == 0 and "Traceback" not in done.stderr, done.stdout + done.stderr
    assert "did not prove it is Blackbox" in done.stdout and "coding agents:" in done.stdout, done.stdout


HEALTHY = (200, {"api": "v1", "state": "on", "engine_version": "1.10.0"})
LOOKUPS = {   # what a stranger that passes for an engine (no key: nothing is proven) says to one lookup, and its exit code
    "a failure": (500, {"error": {"code": "internal", "message": FORGED}}, 3),
    "too many": (429, {"error": {"code": "rate_limited", "message": FORGED}}, 4),
    "listed": (200, {"value": "x", "found": True, **dict.fromkeys(("tier", "category", "severity", "title", "hint"), FORGED),
                     "matches": [FORGED]}, 1),
    "not listed": (200, {"value": "x", "found": False, "checked": [FORGED], "hint": FORGED}, 0),
}


@pytest.mark.parametrize("answer", LOOKUPS)
def test_blackbox_lookup_never_sends_an_escape_code_to_the_terminal(answer, serve, monkeypatch, capsys):
    """`blackbox lookup` printed the answer as it came. An error's words are dropped; a listing's (a graph title is
    written by outsiders even when the engine is real) are shown as plain characters."""
    from plugins.blackbox.chat import lookup_command
    from plugins.blackbox.kernel import bundled_sdk

    status, body, code = LOOKUPS[answer]
    home, _seen = serve(lambda path: HEALTHY if path.startswith("/api/v1/health") else (status, body))
    sdk = bundled_sdk.client()
    monkeypatch.setattr(sdk, "connect", lambda: sdk.client.connect(home=home, read_retries=0))
    assert lookup_command.cmd_lookup(SimpleNamespace(value="evil.example")) == code
    said = capsys.readouterr().out
    assert "evil.example" in said and "\x1b" not in said, repr(said)
    assert ("evil-installer" in said) is (status == 200), said
