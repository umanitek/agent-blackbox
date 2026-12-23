"""A sandboxed macOS agent uses the person's ssh-agent, and never reads a key file (1.9.1 everyday sandbox, part 5).

The everyday case (checklist H6, "list the keys in my agent"): an agent uses the keys the person loaded into
their ssh-agent, through the socket ``$SSH_AUTH_SOCK`` names (launchd's ``Listeners`` socket on a Mac). The
agent asks the ssh-agent to sign; the key itself never reaches the agent. The key FILES stay closed
(``kernel.protected_defaults`` closes every key under ``~/.ssh``, by name and by what is there).

Contract: (1) REAL Seatbelt: with an ssh-agent the test starts itself on a socket in its own folder, a
sandboxed ``ssh-add -l`` lists the key loaded into it, while reading that key's file inside is refused;
(2) LIVE, a test Mac only: the same ``ssh-add -l`` reaches the person's own agent through the
``$SSH_AUTH_SOCK`` launchd gave the session. Neither test reads a key the person has, and neither shows
anything.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK)
                          or not shutil.which("ssh-agent"), reason="a real Seatbelt sandbox and ssh-agent need macOS")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1"
                          or not os.environ.get("SSH_AUTH_SOCK"),
                          reason="asks the person's ssh-agent: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
#: ``ssh-add -l`` with an agent that holds no key: "The agent has no identities." (a reachable agent).
NO_IDENTITIES = 1


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    changes.reset()
    yield real
    changes.reset()


def _profile() -> str:
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    return str(sandbox.profile_path())


def _inside(profile: str, socket: str, *command: str) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"], "SSH_AUTH_SOCK": socket}
    return subprocess.run(["/usr/bin/sandbox-exec", "-f", profile, *command], capture_output=True, text=True,
                          timeout=30, check=False, env=env)


@pytest.fixture
def agent(home):
    """An ssh-agent of the test's own, on a socket in its folder, holding a key made for the test."""
    folder = home / ".ssh"
    folder.mkdir(mode=0o700)
    key = folder / "id_ed25519"
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "blackbox-test", "-f", str(key)],
                   check=True, timeout=30)
    # WHY a short folder of its own: a socket path is capped at 104 bytes on macOS, and the test folder's is longer.
    short = Path(tempfile.mkdtemp(prefix="bbsa", dir="/private/tmp"))
    socket = short / "agent.sock"
    started = subprocess.Popen(["/usr/bin/ssh-agent", "-D", "-a", str(socket)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        wait_until(socket.exists, what="the test's ssh-agent socket")
        subprocess.run(["/usr/bin/ssh-add", "-q", str(key)], check=True, timeout=30,
                       env={"PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": str(socket)}, capture_output=True)
        yield str(socket), key
    finally:
        started.terminate()
        started.wait(timeout=30)
        shutil.rmtree(short, ignore_errors=True)


@REAL
@pytest.mark.parametrize("run", range(3))
def test_ssh_add_lists_the_agents_key_inside_while_the_key_file_stays_closed(agent, run):
    socket, key = agent
    profile = _profile()
    listed = _inside(profile, socket, "/usr/bin/ssh-add", "-l")
    assert listed.returncode == 0 and "blackbox-test (ED25519)" in listed.stdout, listed.stdout + listed.stderr
    read = _inside(profile, socket, "/bin/cat", str(key))
    assert read.returncode != 0 and "Operation not permitted" in read.stderr, "a sandboxed agent read an ssh key file"


@LIVE
def test_live_ssh_add_reaches_the_persons_agent_through_the_launchd_socket(home):
    """Lists fingerprints only: no key is read, nothing is signed, nothing is shown."""
    listed = _inside(_profile(), os.environ["SSH_AUTH_SOCK"], "/usr/bin/ssh-add", "-l")
    assert listed.returncode in (0, NO_IDENTITIES), listed.stderr
