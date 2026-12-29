"""The Hermes Desktop page's Set up click is what allows setup's one root step through the system's password dialog
(DEC-355). Contracts of ``desktop.readiness.start_setup``:

* a run it starts gets the click's single-use ticket (``setup.root_ticket.issue("install")``), and the page is told the
  helper's version and checksum so it can say, just before, which password window opens;
* a click that starts nothing (a run already going) writes no ticket;
* setup starts with an allow-listed environment: what an install needs (home, path, language, proxies, the session's
  display for the dialog), never a variable that loads code or names another helper, and ``BLACKBOX_ROOT_RUNNER``
  naming this install's own root_ticket.

The route itself refuses a caller an AI agent may have started (``plugin_api._refuse_agent_callers``, X1), so a
ticket is only ever written for a click the person's app made.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading

import pytest

from plugins.blackbox.desktop import readiness
from plugins.blackbox.desktop.readiness import SetupRun
from plugins.blackbox.kernel import root_ticket


class _Process:
    pid = 4321

    def __init__(self):
        self._ended = threading.Event()

    def poll(self):
        return None

    def wait(self):
        self._ended.wait(timeout=30)
        return 0


@pytest.fixture()
def run(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    started = []

    def spawn(command, log, cwd, env=None, fds=()):
        started.append({"command": command, "env": env, "fds": tuple(fds),
                        "secret": [os.read(fd, 4096).decode() for fd in fds]})   # read as the child would, at once
        return _Process()

    setup_run = SetupRun(folder=lambda: tmp_path / "desktop_setup", spawn=spawn)
    setup_run.started = started
    return setup_run


def test_a_started_run_gets_the_clicks_ticket_and_the_page_learns_the_helper(run):
    answer = readiness.start_setup(run)
    release = root_ticket.release()
    assert answer["started"] is True
    assert answer["rootDialog"] == {"version": release.version, "checksum": release.sha256[:12]}
    ticket = root_ticket.ticket_file()
    assert ticket.is_file() and '"action": "install"' in ticket.read_text(encoding="utf-8")


def test_a_click_that_starts_nothing_writes_no_ticket(run):
    readiness.start_setup(run)
    root_ticket.ticket_file().unlink()
    second = readiness.start_setup(run)
    assert second["started"] is False and not root_ticket.ticket_file().exists() and "rootDialog" not in second


def test_setup_starts_with_only_the_variables_an_install_needs(run, monkeypatch):
    for name, value in {"LANG": "en_GB.UTF-8", "HTTPS_PROXY": "http://proxy:3128", "DISPLAY": ":0",
                        "LD_PRELOAD": "/tmp/x.so", "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib", "PYTHONPATH": "/tmp/p",
                        "BASH_ENV": "/tmp/rc", "BLACKBOX_HELPER_PATH": "/tmp/netd", "BLACKBOX_HELPER_SHA256": "0" * 64,
                        "BLACKBOX_ROOT_RUNNER": "/tmp/fake"}.items():
        monkeypatch.setenv(name, value)
    readiness.start_setup(run)
    env = run.started[0]["env"]
    assert env["LANG"] == "en_GB.UTF-8" and env["HTTPS_PROXY"] == "http://proxy:3128" and env["DISPLAY"] == ":0"
    assert env["HOME"] and env["PATH"]
    for name in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "BASH_ENV", "BLACKBOX_HELPER_PATH",
                 "BLACKBOX_HELPER_SHA256"):
        assert name not in env, name
    assert env["BLACKBOX_ROOT_RUNNER"] == str(root_ticket.runner_file())


def test_the_run_inherits_the_click_s_secret_by_a_pipe_and_the_ticket_holds_only_its_hash(run):
    """The security review's forged ticket: the secret goes to setup's process by an inherited pipe, never a file."""
    readiness.start_setup(run)
    started = run.started[0]
    fd = int(started["env"][root_ticket.SECRET_FD_VARIABLE])
    assert started["fds"] == (fd,) and len(started["secret"]) == 1
    secret = started["secret"][0]
    ticket = json.loads(root_ticket.ticket_file().read_text(encoding="utf-8"))
    assert secret and secret not in json.dumps(ticket)
    assert ticket["proof"] == hashlib.sha256(secret.encode()).hexdigest()


def test_the_setup_command_passes_the_pipe_on_to_the_installer(monkeypatch):
    setup = __import__("plugins.blackbox.setup", fromlist=["inherited_fds"])
    read, write = os.pipe()
    try:
        assert setup.inherited_fds({root_ticket.SECRET_FD_VARIABLE: str(read)}) == (read,)
        assert setup.inherited_fds({}) == () and setup.inherited_fds({root_ticket.SECRET_FD_VARIABLE: "x"}) == ()
        assert setup.inherited_fds({root_ticket.SECRET_FD_VARIABLE: "987654"}) == ()   # not an open fd
    finally:
        os.close(read)
        os.close(write)
