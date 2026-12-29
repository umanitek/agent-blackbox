"""Positive socket placement: the one readable process holding the connection's own socket is the asker, and an
unreadable process never decides (security review of the desktop pairing fixes; A3 refused).

Live round 2026-12-24: on a fresh Ubuntu desktop the person's unreadable processes included gpg-agent (git's commit
signing starts it; it makes itself undumpable), and the lookup counted any unreadable process that could share the
browser's socket as could-not-tell, so the paired browser lost its token and the owner key read as unplaced. A3 (let
the paired browser's cookie pass from an unplaced connection) was refused: an agent outside the sandbox can restart
the person's browser with a debugging port, detached, so a cookie proves nothing. Instead the kernel names the
connection's own socket (sock_diag: its inode and the uid that made it) and the readable process holding exactly
it is judged; unreadable processes are ignored; with no readable holder the caller is unplaced.

Contracts, end to end through ``who_asks``, the dashboard's v1 scope and its session route:
* gpg-agent (unreadable, daemonized in the browser's scope) beside the paired browser: the browser is the
  owner's caller, the owner key keeps OWNER with no HIGH, and the paired cookie gets the token;
* a non-dumpable process holding the connection (with a copied cookie and the owner key): UNIDENTIFIED, the
  owner key's HIGH finding ``blackbox-owner-key-from-unplaced-process``, and no token for the cookie;
* a socket another user made is not this user's to place; two readable holders are could-not-tell.
"""

from __future__ import annotations

import functools
import os

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import build_v1

pytestmark = pytest.mark.browser_pairing

UID = os.getuid()
SCOPE = f"/user.slice/user-{UID}.slice/session-c1.scope"
FIREFOX = "/usr/lib/firefox/firefox-bin"
READ, CHANGE = "/api/v1/findings", "/api/v1/agents/rescan"


def _process(root, pid: int, parent: int, name: str, links: list[str] | None, uid: int = UID, cgroup: str = SCOPE,
             started: int = 0, capabilities: int = 0, id_map: str = "0 0 4294967295") -> None:
    """A process as the kernel shows it to this user: status (four ordinary uids, its CapPrm), stat, cgroup and
    uid_map always, its children list (the kernel shows it to anyone); descriptors only when *links* is given (an
    undumpable process has none readable). It is listed in its parent's children."""
    folder = root / str(pid)
    folder.mkdir(parents=True)
    (folder / "status").write_text(f"Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nCapPrm:\t{capabilities:016x}\n", encoding="ascii")
    fields = ["S", str(parent), str(pid), str(pid)] + ["0"] * 15 + [str(started)] + ["0"] * 10
    (folder / "stat").write_text(f"{pid} ({name}) {' '.join(fields)}\n", encoding="ascii")
    (folder / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")
    (folder / "uid_map").write_text(f"         {id_map}\n", encoding="ascii")
    (folder / "task" / str(pid)).mkdir(parents=True)
    (folder / "task" / str(pid) / "children").touch()
    siblings = root / str(parent) / "task" / str(parent) / "children"
    if siblings.exists():
        siblings.write_text(siblings.read_text(encoding="ascii") + f"{pid} ", encoding="ascii")
    if links is not None:
        (folder / "fd").mkdir()
        for number, target in enumerate(links):
            os.symlink(target, folder / "fd" / str(number))


def _desktop(root, firefox_holds: bool = True) -> None:
    """The round's Xfce login: the shell, Firefox holding the dashboard connection (socket:[555]) when
    *firefox_holds*, and gpg-agent started by git's commit signing, undumpable and daemonized beside it (parent 1,
    in the browser's login scope), as on the round's guest."""
    _process(root, 1510, 1, "bash", [])
    _process(root, 1600, 1510, "firefox-bin", ["/dev/null", "socket:[555]"] if firefox_holds else ["/dev/null"])
    _process(root, 1650, 1, "gpg-agent", None)


@pytest.fixture
def placed(tmp_path, monkeypatch):
    """``who_asks`` on the copy the dashboard loads, with the real Linux lookup over a built /proc; the rest of the
    platform answers as for a Firefox from Mozilla's package whose parents are the person's shell."""
    root = tmp_path / "proc"
    root.mkdir()
    connections = load_blackbox("agent_hooks.observe.platform.linux.connections")
    socket_uid = {"uid": UID}
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, socket_uid["uid"]), raising=False)
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555, raising=False)   # the lookup before placement
    asker = load_blackbox("agent_hooks.observe.asker")
    observe = load_blackbox("agent_hooks.observe")
    proc = observe.Proc
    chain = {1600: proc(1600, 1510, 0.0, FIREFOX), 1510: proc(1510, 1, 0.0, "/bin/bash"), 1: proc(1, 0, 0.0, "/sbin/init")}
    monkeypatch.setattr(observe, "ancestry", lambda pid: chain if pid == 1600 else {})
    for name, answer in (("connection_owner", functools.partial(connections.connection_owner, proc_root=str(root))),
                         ("responsible_pid", lambda pid: pid), ("process_path", lambda pid: FIREFOX if pid == 1600 else ""),
                         ("browser_signer", lambda pid: "Firefox" if pid == 1600 else ""), ("process_argv", lambda pid: [FIREFOX]),
                         ("process_variable", lambda pid, name: ""), ("process_cwd", lambda pid: "/home/person"),
                         ("agent_scope", lambda pid: ""), ("package_preload", lambda pid, name, value: False)):
        monkeypatch.setattr(asker.platform, name, answer, raising=False)
    return root, lambda: asker.who_asks(40001, 9700), socket_uid


@pytest.fixture
def recorded(monkeypatch):
    """Every row written to the audit trail: the plugin's own (``audit.record``) and one filed under another recorder
    (``audit.record_for``, as the owner key's HIGH findings are: an agent, the sandbox, or a program not identified)."""
    rows, audit = [], load_blackbox("audit")
    monkeypatch.setattr(audit, "record", lambda **kwargs: rows.append(kwargs))
    monkeypatch.setattr(audit, "record_for", lambda framework, **kwargs: rows.append({**kwargs, "framework": framework}))
    return rows


def _highs(rows) -> list[str]:
    return [finding["identifier"] for row in rows for finding in row.get("findings") or ()]


def _paired_cookie_gets_the_token(v1, monkeypatch, asker) -> bool:
    gate = load_blackbox("dashboard.session_gate")
    monkeypatch.setattr(gate, "asker_of", lambda _request: asker, raising=False)
    v1.client.cookies.set(gate.BROWSER_COOKIE, gate._pair_new_browser())
    return bool(v1.client.get("/api/session").json().get("token"))


def test_gpg_agent_beside_the_paired_browser_never_hides_it(placed, tmp_path, monkeypatch, recorded):
    """Red on 02a030d882: the unreadable gpg-agent in the browser's scope made the answer
    could-not-tell, so the owner key read as unplaced (a HIGH) and the paired browser got no token."""
    root, who_asks, _ = placed
    _desktop(root)
    asker = who_asks()
    assert asker.pid == 1600 and asker.placed and asker.may_pair, asker
    v1 = build_v1(tmp_path, monkeypatch)
    v1.caller["asker"] = asker
    assert v1.client.get(READ, headers={"X-Blackbox-Token": v1.bearer}).status_code == 200
    assert _highs(recorded) == []
    assert _paired_cookie_gets_the_token(v1, monkeypatch, asker)


def test_a_non_dumpable_holder_with_a_copied_cookie_is_unidentified_with_a_high(placed, tmp_path, monkeypatch, recorded):
    """Only an undumpable process holds the connection (an agent's, holding a copied cookie and the owner key): nothing
    readable places it, so it is UNIDENTIFIED with the owner key's HIGH, and the cookie gets no token."""
    root, who_asks, _ = placed
    _desktop(root, firefox_holds=False)
    _process(root, 4410, 1, "python3", None)   # undumpable; its descriptor (socket:[555]) can not be read
    asker = who_asks()
    assert asker.pid == 0 and not asker.placed
    v1 = build_v1(tmp_path, monkeypatch)
    v1.caller["asker"] = asker
    answer = v1.client.get(READ, headers={"X-Blackbox-Token": v1.bearer})
    assert answer.status_code == 401 and answer.json()["error"]["code"] == "not_authorized"
    assert set(_highs(recorded)) == {"blackbox-owner-key-from-unplaced-process"}
    assert not _paired_cookie_gets_the_token(v1, monkeypatch, asker)


def test_a_socket_another_user_made_is_not_placed(placed):
    root, who_asks, socket_uid = placed
    _desktop(root)
    socket_uid["uid"] = UID + 1
    assert who_asks().pid == 0


def test_two_readable_holders_are_could_not_tell(placed):
    """A fork that kept the connection: either may answer, so neither is named."""
    root, who_asks, _ = placed
    _desktop(root)
    _process(root, 1601, 1600, "firefox-bin", ["socket:[555]"])
    assert who_asks().pid == 0


# --- C1: an inherited copy sits in the holder's parent or child; the person's service manager excepted -------------

USER_SERVICE = f"/user.slice/user-{UID}.slice/user@{UID}.service"
BOOT, MANAGER_TICK = 1797864248, 3807040            # the test droplet's btime and systemd --user's start tick
FIRST_LOGIN_US = 1797902318837402                   # logind's REALTIME for the person there: 0.4 s after the manager
WAKE_ALARM = 1 << 35                                # what systemd 255 gives a user manager


@pytest.mark.parametrize("relation", ["parent", "child"])
def test_an_unreadable_parent_or_child_holding_the_inherited_socket_is_could_not_tell(placed, relation):
    """C1, red on e9da15a036: an agent's undumpable process started detached (systemd-run --user, setsid) opens the
    connection, then starts the real browser as its child, which inherits the socket: the browser was the one
    readable holder and paired while the agent wrote on the connection. A child the browser started that can not
    be read is the same shape."""
    root, who_asks, _ = placed
    if relation == "parent":
        _process(root, 4400, 1, "python3", None, cgroup=f"{USER_SERVICE}/app.slice/run-u7.service")   # undumpable, holds socket:[555]
        _process(root, 1600, 4400, "firefox-bin", ["/dev/null", "socket:[555]"], cgroup=f"{USER_SERVICE}/app.slice/run-u7.service")
    else:
        _desktop(root)
        _process(root, 1700, 1600, "helper", None)   # undumpable, may hold the inherited copy
    assert who_asks().pid == 0


def _gnome_app(tmp_path, monkeypatch, root, *, capabilities: int = WAKE_ALARM, id_map: str = "0 0 4294967295",
               started: int = MANAGER_TICK) -> None:
    """GNOME: Firefox launched from the overview, reparented to the person's systemd --user (unreadable: it holds
    CAP_WAKE_ALARM), which is the parent of every program GNOME starts; logind's record of the first login."""
    login = load_blackbox("agent_hooks.observe.platform.linux.login_processes")
    users = tmp_path / "users"
    users.mkdir()
    (users / str(UID)).write_text(f"NAME=person\nSTATE=active\nREALTIME={FIRST_LOGIN_US}\n", encoding="ascii")
    monkeypatch.setattr(login, "USERS_ROOT", str(users))
    monkeypatch.setattr(login, "RECORD_OWNER", UID)   # the built record is this user's file; logind's is root's
    (root / "self").mkdir()
    (root / "self" / "status").write_text("Name:\tpython3\nCapPrm:\t0000000000000000\n", encoding="ascii")
    (root / "self" / "uid_map").write_text("         0          0 4294967295\n", encoding="ascii")
    (root / "stat").write_text(f"cpu  1 2 3\nbtime {BOOT}\n", encoding="ascii")
    _process(root, 900, 1, "systemd", None, cgroup=f"{USER_SERVICE}/init.scope", started=started, capabilities=capabilities, id_map=id_map)
    _process(root, 1600, 900, "firefox-bin", ["/dev/null", "socket:[555]"], cgroup=f"{USER_SERVICE}/app.slice/snap.firefox.firefox-1.scope")


def test_the_persons_service_manager_as_the_parent_is_placed(placed, tmp_path, monkeypatch):
    """GNOME: the browser's unreadable parent is the person's own systemd --user (init.scope, parent 1, a capability
    of root's in the init user namespace, started at the first login): the browser is placed."""
    root, who_asks, _ = placed
    _gnome_app(tmp_path, monkeypatch, root)
    assert who_asks().pid == 1600


#: Look-alikes of the manager as the browser's parent: none is root's.
NOT_THE_MANAGER = {
    "its own user namespace": {"capabilities": (1 << 41) - 1, "id_map": "0 1000 1"},   # unshare -r: a full CapPrm that means nothing
    "no capability": {"capabilities": 0},                                                  # an agent's undumpable look-alike
    "started long after the first login": {"started": MANAGER_TICK + 120 * os.sysconf("SC_CLK_TCK")},
}


@pytest.mark.parametrize("change", sorted(NOT_THE_MANAGER))
def test_a_look_alike_of_the_manager_as_the_parent_is_could_not_tell(placed, tmp_path, monkeypatch, change):
    """(4), the red-team's hardening: the capability is read against the INIT user namespace, so a process in its
    own (``unshare -r``), whose full CapPrm is red on c97f20b171's rule, is refused; so are no capability and a
    start outside the login window."""
    root, who_asks, _ = placed
    _gnome_app(tmp_path, monkeypatch, root, **NOT_THE_MANAGER[change])
    assert who_asks().pid == 0, change
