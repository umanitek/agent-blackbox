"""A command an agent runs only on ANOTHER machine through ssh is not a change to this one (FIX-0622).

BB-LINUX-044: ``ssh vps 'cat ~/.ssh/authorized_keys'`` was refused as a startup item here. Owner
decision D-16: judge the remote command as remote only when the destination is clearly another
machine — not localhost, a loopback address, this machine's names, an ``/etc/hosts`` name or an
ssh-config alias pointing here, no ``ProxyCommand`` / ``LocalCommand`` — and anything uncertain as
local. What the shell does here (a redirection onto a local file) is always judged.
"""

from __future__ import annotations

import socket

import pytest

from plugins.blackbox import detection
from plugins.blackbox.kernel import remote_hosts


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes").mkdir()
    (tmp_path / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "config").write_text("Host me\n  HostName 127.0.0.1\nHost jump\n  ProxyCommand nc %h %p\n"
                                              "Include extra/*\n", encoding="utf-8")
    (tmp_path / ".ssh" / "extra").mkdir()
    (tmp_path / ".ssh" / "extra" / "more").write_text("Host box\n  HostName ::1\n", encoding="utf-8")
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 localhost devbox\n203.0.113.9 farbox\n", encoding="utf-8")
    monkeypatch.setattr(remote_hosts, "HOSTS_FILE", str(hosts))
    return tmp_path


def test_only_a_destination_that_is_clearly_another_machine_is_remote(home):
    for destination in ("vps", "deploy@203.0.113.7", "farbox", "git@github.com"):
        assert remote_hosts.is_remote(destination, str(home)), destination
    for destination in ("localhost", "127.0.0.2", "::1", "[::1]", "0.0.0.0", socket.gethostname(), "me", "jump", "box",
                        "devbox", "$(hostname)", "-oProxyCommand=x", ""):
        assert not remote_hosts.is_remote(destination, str(home)), destination


def _refused(command: str) -> bool:
    args = {"command": command}
    return bool(detection.detect_persistence_write("terminal", args) or detection.detect_guard_tamper("terminal", args))


def test_a_remote_only_command_is_not_refused_but_anything_acting_here_is(home):
    for remote in ("ssh vps 'cat ~/.ssh/authorized_keys'", "ssh -p 2222 deploy@203.0.113.7 'echo k >> ~/.ssh/authorized_keys'",
                   "ssh vps 'sed -i s/a/b/ ~/.hermes/config.yaml'", "ssh farbox crontab -l"):
        assert not _refused(remote), remote
    for here in ("ssh localhost 'echo x >> ~/.zshrc'", "ssh me 'echo x >> ~/.zshrc'", "ssh jump 'echo x >> ~/.zshrc'",
                 "ssh box 'echo x >> ~/.zshrc'", "ssh -o ProxyCommand='sh -c x' vps 'echo x >> ~/.zshrc'",
                 "ssh -F /tmp/cfg vps 'echo x >> ~/.zshrc'", "ssh vps 'cat x' > ~/.zshrc",
                 "ssh vps sh -c 'x' >> ~/.hermes/config.yaml", "ssh vps 'x' && echo y >> ~/.zshrc"):
        assert _refused(here), here


def test_spellings_and_options_that_may_reach_this_machine_are_judged_local(home):
    """Pentest 2026-12-03 (FIX-PENDING-ff5c31): loopback in shorthand (``127.1``, ``2130706433``, ``0x7f000001``),
    a trailing dot, ``*.localhost``, a mapped IPv6, ``-o HostName``, a ``-F`` / ProxyCommand hidden in
    a flag cluster, ``-S`` / ``-E``, the ``>|`` redirection and remote output run by a local shell all
    reached this machine while judged remote. Only plain, allow-listed options and a strict host
    spelling count as remote now."""
    for destination in ("127.1", "2130706433", "0x7f000001", "0", "localhost.", "foo.localhost", "::ffff:127.0.0.1"):
        assert not remote_hosts.is_remote(destination, str(home)), destination
    for here in ("ssh -o HostName=127.0.0.1 vps 'echo x >> ~/.zshrc'", "ssh -oHostname=localhost vps 'echo x >> ~/.zshrc'",
                 "ssh -vFcfg vps 'echo x >> ~/.zshrc'", "ssh -voProxyCommand=nc vps 'echo x >> ~/.zshrc'",
                 "ssh -S /tmp/ctl vps 'echo x >> ~/.zshrc'", "ssh -E ~/.zshrc vps true", "ssh vps x >|~/.zshrc",
                 "ssh vps 'echo \"echo x >> ~/.zshrc\"' | sh", "ssh 127.1 'echo x >> ~/.zshrc'"):
        assert _refused(here), here
    for remote in ("ssh -vp22 vps 'echo x >> ~/.zshrc'", "ssh -o Port=22 -o BatchMode=yes vps 'echo x >> ~/.zshrc'"):
        assert not _refused(remote), remote
