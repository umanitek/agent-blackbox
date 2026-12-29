"""The route each v1 change is judged as by the approvals gate is named ONCE, and the route table's ``may_hold`` is
whether that route's write can be held (the code-quality review of the engine SDK line, ENGINE MUST 2).

``changes.through_approvals`` hands its route to ``approvals.decide``; a route with no judge applies at once, so a
misspelt route would turn a held change into an applied one and nothing would say so. And ``may_hold`` was a hand copy
of which writes the judges hold.

Contracts:
- every changing v1 row names the route it is judged as (``Route.judged_as``), or is on a named list here saying why
  it has none (no approvals judge sees it, or the route depends on the request);
- a row's ``may_hold`` is exactly ``approvals.gated(row.judged_as)``;
- a judged route that is not gated is on the named list of strengthen-only writes (it only ever tightens);
- the engine sends each change on its row's ``judged_as`` (a spy on ``through_approvals``), never a route of its own.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import approvals
from plugins.blackbox.engine import asks, configuration, contract, file_page, models, network
from plugins.blackbox.engine.changes import Outcome

BY_OPERATION = {route.operation: route for route in contract.ROUTES}
CHANGING = [route for route in contract.ROUTES if route.changes and not route.internal]

#: Changing rows no approvals judge sees, each with why.
NOT_JUDGED = {
    "approvals.answer": "the companion app's signed answer to a held change",
    "approvals.challenge": "blackbox approve's first step on a held change",
    "approvals.confirm": "blackbox approve's second step on a held change",
    "approvals.pair": "held by the pairing gate itself (approvals.GATE.pair), never a judge",
    "permissions.request": "an agent's ask: the person answers it",
    "agents.protect_all": "protects every agent: only ever tightens",
    "agents.rescan": "reads the agents again",
    "threats.sync": "syncs the threat graph",
    "settings.delete_prompt_text": "deletes kept prompt text",
    "notifications.lease": "the notifier's own bookkeeping",
    "notifications.delivered": "the notifier's own bookkeeping",
    "notifications.test": "a test notification",
    "notifications.allow": "the notifier's own permission",
}
#: Changing rows whose judged route depends on the request: an add-on's write, judged by the add-on's own judge.
BY_REQUEST = {"shields.change_addition"}
#: The judged writes that only ever tighten protection (shield, write): no judge, so never held.
STRENGTHEN_ONLY = {("network-shield", "ssh-key-unapprove"), ("network-shield", "ssh-key-remove"),
                   ("network-shield", "freeze"), ("network-shield", "posture-refresh"),
                   ("network-shield", "end-session"), ("network-shield", "block-address"),
                   ("file-shield", "protect"), ("file-shield", "open-protected")}


def _strengthen_only() -> set[str]:
    return {approvals.shield_route(shield, write) for shield, write in STRENGTHEN_ONLY}


def test_every_changing_row_names_the_route_it_is_judged_as_or_why_it_has_none():
    unnamed = {route.operation for route in CHANGING if not route.judged_as}
    assert unnamed == set(NOT_JUDGED) | BY_REQUEST
    assert not [route.operation for route in contract.ROUTES if route.judged_as and not route.changes]


@pytest.mark.parametrize("route", [route for route in CHANGING if route.operation not in {*NOT_JUDGED, *BY_REQUEST}],
                         ids=lambda route: route.operation)
def test_a_rows_may_hold_is_whether_its_judged_route_can_be_held(route):
    assert route.may_hold is approvals.gated(route.judged_as)
    assert approvals.gated(route.judged_as) or route.judged_as in _strengthen_only()


def test_every_strengthen_only_write_is_a_judged_route_of_some_row():
    """The named list holds no stale entry: each is the judged route of a row that is never held."""
    judged = {route.judged_as for route in CHANGING if not route.may_hold}
    assert _strengthen_only() <= judged


@pytest.fixture()
def sent(monkeypatch):
    """The route each engine module hands the approvals gate, recorded; nothing is applied."""
    routes: list[str] = []

    def spy(route, _payload, _apply):
        routes.append(route)
        return Outcome()
    for module in (asks, configuration, file_page, network):
        monkeypatch.setattr(module, "through_approvals", spy)
    return routes


@pytest.mark.parametrize(("operation", "call"), [
    ("protection.set", lambda: configuration.set_protection(models.ProtectionChange(stopped=True))),
    ("threats.accept_listing", configuration.accept_listing),
    ("permissions.set", lambda: asks.set_permission(models.PermissionChange(capability="docker", mode="allow"))),
    ("shields.files.protect", lambda: file_page.FilePage().protect_item("/tmp/x")),
    ("shields.files.unprotect", lambda: file_page.FilePage().unprotect_item("/tmp/x")),
    ("permissions.clear", lambda: file_page.FilePage().permission_clear(models.PermissionClear(row="r1"))),
    ("shields.network.freeze_machine", lambda: network.freeze_machine(models.Freeze())),
    ("shields.network.unblock", lambda: network.unblock(models.AddressUnblock(ip="192.0.2.1"))),
    ("shields.network.posture_refresh", network.posture_refresh),
], ids=lambda value: value if isinstance(value, str) else "")
def test_the_engine_sends_each_change_on_its_rows_judged_route(sent, operation, call):
    call()
    assert sent == [BY_OPERATION[operation].judged_as]
