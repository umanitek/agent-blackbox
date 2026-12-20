"""New namespaces an agent makes itself are refused on Linux unless allowed for that agent (DEC-165).

Review (HIGH) of the enforcing seccomp step: clone and unshare were allowed with any flags, so an agent
could still make new user and network namespaces. The launcher now refuses any namespace flag unless
the policy says ``nested allow``; the plugin writes ``nested refuse`` unless the person allowed the
``nested-sandboxes`` permission for the agent (Claude Code's bubblewrap, Chromium's sandbox, rootless
Podman), and writes the line only to a launcher whose probe names it (an older one refuses a whole
policy with a line it does not know).
"""

from __future__ import annotations

from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile


def _lines(monkeypatch, knows: bool, allowances: Allowances) -> list[str]:
    monkeypatch.setattr(probe, "probe", lambda *_a, **_k: {"nested_switch": True} if knows else {})
    return profile.permission_lines(allowances, home="/home/me", runtime="/run/user/1000")


def test_new_namespaces_are_refused_unless_allowed_for_the_agent(monkeypatch):
    assert "nested refuse" in _lines(monkeypatch, True, Allowances())
    assert "nested allow" in _lines(monkeypatch, True, Allowances(lifted=frozenset({profile.NESTED_PERMISSION})))


def test_an_older_launcher_never_gets_the_line(monkeypatch):
    assert not any(line.startswith("nested ") for line in _lines(monkeypatch, False, Allowances()))


def test_the_permission_the_launcher_reads_is_in_the_catalogue_blocked_by_default():
    """DN-0272: the per-agent permission exists, decided per agent in the profile, blocked unless allowed (DEC-165)."""
    from plugins.blackbox.shields.files.sandbox.permissions import catalogue
    from plugins.blackbox.shields.files.sandbox.permissions.model import Mode, Route

    entry = catalogue.BY_ID[profile.NESTED_PERMISSION]
    assert entry.route == Route.PROFILE and entry.default == Mode.BLOCK and Mode.ALLOW in entry.modes
    assert entry.controllable == catalogue.LINUX


def test_the_permission_says_plainly_that_rootless_podman_can_not_run_inside():
    """BB-LINUX-096 (Low, decided: say so): with the permission allowed, bubblewrap and a browser's
    sandbox work, but rootless Podman still fails: it needs the setuid newuidmap, and no process in
    Blackbox's sandbox may gain privileges. The person reads that before allowing it, not after."""
    from plugins.blackbox.shields.files.sandbox.permissions import catalogue
    permission = next(each for each in catalogue.PERMISSIONS if each.id == "nested-sandboxes")
    assert permission.note == (catalogue.NESTED_PODMAN_NOTE if catalogue.LINUX else "Linux only")
    text = f"{permission.unlocks} {catalogue.NESTED_PODMAN_NOTE}".lower()
    assert "bubblewrap" in text and "browser" in text
    assert "podman" in text and "newuidmap" in text and "not" in text, text


def test_allowing_nested_sandboxes_says_what_the_netlink_list_still_refuses_them():
    """The manager's note on socket-families: the netlink protocol list holds inside an agent's own
    sandbox too, so the permission names what fails there: nft and conntrack in the agent's own network
    and hot-plug listeners. No Podman claim: BB-LINUX-096 decided rootless Podman does not run inside."""
    from plugins.blackbox.shields.files.sandbox.permissions import catalogue

    cost = catalogue.BY_ID[profile.NESTED_PERMISSION].cost
    assert "nft" in cost and "conntrack" in cost and "hot-plug" in cost and "podman" not in cost.lower(), cost


def test_allowing_nested_sandboxes_says_the_kernels_proc_files_are_then_not_hidden():
    """The manager's decision on the /proc masks (DOM-006 N29): they are made only while nested
    sandboxes are refused (the kernel would refuse those sandboxes their own /proc under them), so the
    permission's cost names what the person gives up by allowing it."""
    from plugins.blackbox.shields.files.sandbox.permissions import catalogue

    cost = catalogue.BY_ID[profile.NESTED_PERMISSION].cost
    assert "/proc" in cost and "hidden" in cost, cost
