"""What a sandboxed Linux agent can ask a privileged service for (LOOP-003 N14).

The system bus (polkit's no-password actions in an active session: udisks2 mounts, NetworkManager,
logind) and the person's systemd are hidden from every agent, and no-new-privileges stops setuid
helpers (sudo, pkexec, su); the helper's real-kernel suite proves both. This file covers the
privileged services reached by their OWN socket, not the bus: pcscd hands any local process the
person's smartcard or security key (a PIV key, an OpenPGP card), so it is hidden too. The agent's own
signing still goes through gpg-agent (its socket is kept; scdaemon runs outside).
"""

from __future__ import annotations

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import profile

RUNTIME = "/run/user/1000"


def test_every_agent_is_refused_the_smartcard_service_and_the_system_bus(tmp_path):
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)
    lines = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME).splitlines()
    assert "hide-socket /run/pcscd/pcscd.comm" in lines, "the person's smartcard and security key"
    assert "hide-socket /run/snapd.socket" in lines, "snapd installs snaps as root for a logged-in caller"
    assert f"hide-file {tmp_path}/home/.snap/auth.json" in lines, "the person's snap store login"
    assert "hide-socket /run/dbus/system_bus_socket" in lines and "bus refuse" in lines


def test_the_keyrings_own_sockets_are_hidden_and_its_ssh_agent_is_kept_on_purpose(tmp_path):
    """Review (F4): gnome-keyring serves the login keyring's items and the person's certificates and
    keys outside D-Bus too, through {runtime}/keyring/control and its PKCS#11 slot
    {runtime}/keyring/pkcs11. Both are hidden. Its ssh agent ({runtime}/keyring/ssh, gcr's
    {runtime}/gcr/ssh) is the same class as gpg-agent's, kept so git pushes over ssh work, and named."""
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)
    lines = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME).splitlines()
    for socket in ("keyring/control", "keyring/pkcs11"):
        assert f"hide-socket {RUNTIME}/{socket}" in lines, socket
    for socket in ("keyring/ssh", "gcr/ssh"):
        assert f"{{runtime}}/{socket}" in profile.REACHABLE_ON_PURPOSE and f"hide-socket {RUNTIME}/{socket}" not in lines, socket


def test_systemds_varlink_services_and_cups_are_hidden_and_user_lookups_kept(tmp_path):
    """Review (N14): systemd's varlink services (/run/systemd/io.systemd.*: Credentials, Hostname,
    sysext…; machined's and homed's in their own folders) answer without the bus, some checking polkit themselves for an
    active session's no-password actions; none is something an agent needs. CUPS takes print jobs and
    queue changes. The user database (/run/systemd/userdb) and the journal stay: user lookups and
    logging need them."""
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)
    lines = profile.render(places, home=str(tmp_path / "home"), runtime=RUNTIME).splitlines()
    assert "hide-socket-glob /run/systemd/io.systemd.*" in lines
    for folder in ("machine", "home"):   # a glob matches one path part: each folder is named
        assert f"hide-socket-glob /run/systemd/{folder}/io.systemd.*" in lines, folder
    assert not any("/run/systemd/resolve" in line for line in lines), "name lookups keep Resolve"
    assert "hide-socket /run/cups/cups.sock" in lines
    assert not any("/run/systemd/userdb" in line or "/run/systemd/journal" in line for line in lines)
