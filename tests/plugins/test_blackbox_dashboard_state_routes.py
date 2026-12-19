"""Every route of the dashboard that changes something is either held by the approval gate or known harmless.

LOOP-004 N1 (scorecard M-A7): ``/api/session`` hands the change token to any loopback client, by
design — every agent's hook needs it, and a secret in a file the person's programs can read would not
be one (CWE-306: a critical function needs its own authentication; here, the person's confirmation).
So the token is NOT the line between the person and a local program; the approval gate is
(``approvals.gated``). This test holds the line for every state-changing route the real app has:

* ``GATED`` — a change that can turn protection down is held for the person (``approvals.gated``);
* ``STRENGTHENS`` — it can only add protection;
* ``ANSWERS`` — it computes an answer and records nothing as the person's or an agent's;
* ``PROVEN`` — it records, but only what its sender is proven to be (DEC-144: the hook runner);
* ``APPROVAL`` — a step of the approval itself, each proven by the person (password, root, paired key);
* ``OWN_DATA`` — the person's own data or session (a privacy right, a notification lease), no protection;
* ``OPEN`` — a known finding not fixed yet, named by its record, so it is never forgotten.

A route that appears without a class fails here: whoever adds it decides which it is.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.approvals import gated
from plugins.blackbox.dashboard import server

GATED, STRENGTHENS, ANSWERS, PROVEN, APPROVAL, OWN_DATA, OPEN = (
    "gated", "strengthens", "answers", "proven", "approval", "own-data", "open")

#: Every state-changing route, its class and why.
ROUTES = {
    "/api/settings": (GATED, "Block to Audit, shields, protected paths, sharing: judged by approvals.weakening"),
    "/api/agents/protection": (GATED, "switching an agent's protection off"),
    "/api/agent-hooks/protection": (GATED, "removing an agent's hooks"),
    "/api/protection/stop": (GATED, "the person's Stop"),
    "/api/verified/accept-listing": (GATED, "believing a smaller verified list the node has not proven"),
    "/api/shields/{shield_id}/api/{name}": (GATED, "each shield judges its own writes (ShieldApi.weakening)"),
    "/api/agent-coverage/protect-all": (STRENGTHENS, "installs hooks in every agent found"),
    "/api/protection/watch": (STRENGTHENS, "a new rule starts in watch; taking one off goes through /api/settings"),
    "/api/protection/watch/promote": (STRENGTHENS, "a watch rule now blocks"),
    "/api/agents/rescan": (STRENGTHENS, "looks for agents again"),
    "/api/sync": (STRENGTHENS, "fetches the verified graph again"),
    "/api/protection/watch/suggest": (ANSWERS, "a rule pre-filled from a finding, for the person to confirm"),
    "/api/guard/verdict": (ANSWERS, "another runtime's verdict; nothing recorded"),
    "/api/guard/after": (ANSWERS, "another runtime's after-call verdict; nothing recorded"),
    "/api/agent-instances/detail": (ANSWERS, "reads one instance (POST so the token is asked)"),
    "/api/agent-instances/export": (ANSWERS, "exports the person's history to them"),
    "/api/playground/run": (ANSWERS, "plays a simulated attack against the guard"),
    "/api/playground/wallets/run": (ANSWERS, "plays a simulated wallet attack against the guard"),
    "/api/blackbox-chat": (ANSWERS, "the assistant answers questions; it changes no setting"),
    "/api/agent-hooks/event": (PROVEN, "recorded only when the agent's own hook runner sent it (DEC-144)"),
    "/api/companion/approvals/pair": (APPROVAL, "a first key is held for the person (FIX-0853)"),
    "/api/browser-pair": (APPROVAL, "holds a browser pairing for the person; grants nothing (dashboard.session_gate)"),
    "/api/browser-pair/confirm": (APPROVAL, "the person's password through the system prompt"),
    "/api/browser-pair/claim": (APPROVAL, "only a pairing the person confirmed (blackbox approve), once"),
    "/api/companion/approvals/answer": (APPROVAL, "signed with the paired key"),
    "/api/approvals/confirm": (APPROVAL, "the system's password prompt"),
    "/api/approvals/terminal-challenge": (APPROVAL, "blackbox approve, step 1"),
    "/api/approvals/terminal-confirm": (APPROVAL, "blackbox approve, step 2: root wrote the challenge"),
    "/api/agent-instances/prompt-text/delete": (OWN_DATA, "the person's right to delete their recorded prompts; the audit log stays"),
    "/api/notifications/allow": (OWN_DATA, "asks the system for permission to notify"),
    "/api/notifications/settings": (OWN_DATA, "opens the system's notification settings"),
    "/api/notifications/test": (OWN_DATA, "sends a test notification"),
    "/api/notifications/lease": (OWN_DATA, "which process shows notifications"),
    "/api/notifications/delivered": (OWN_DATA, "marks a notification shown"),
    "/api/agent-model/nous": (OWN_DATA, "starts the person's own sign-in in their browser"),
    "/api/agent-model/nous/cancel": (OWN_DATA, "cancels that sign-in"),
    "/api/agent-model/key": (OPEN, "private security finding (2026-12-13): a token holder can replace the agent's API key "
                                   "with one for an account it controls (the agent's conversations go there)"),
    "/api/agent-model/model": (OPEN, "same finding: changes the agent's model"),
    "/api/agent-model/recommended": (OPEN, "same finding: changes the agent's model"),
    "/api/agent-model/disconnect": (OPEN, "same finding: signs the agent out"),
}
_CHANGES = {"POST", "PUT", "PATCH", "DELETE"}


@pytest.fixture(scope="module")
def state_routes(tmp_path_factory):
    home = tmp_path_factory.mktemp("home")
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("HOME", str(home))
        patch.setenv("HERMES_HOME", str(home / ".hermes"))
        patch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
        (home / ".hermes" / "blackbox").mkdir(parents=True)
        app = server.create_app()
    return {route.path for route in app.routes if _CHANGES & set(getattr(route, "methods", None) or ())}


def test_every_state_changing_route_has_a_class(state_routes):
    unknown = sorted(state_routes - set(ROUTES))
    assert not unknown, f"classify these routes in ROUTES (gated, strengthens, answers…): {unknown}"


def test_no_class_names_a_route_the_app_does_not_have(state_routes):
    assert not sorted(set(ROUTES) - state_routes), "a route left the app: take it out of ROUTES"


def test_the_gated_class_is_exactly_what_the_gate_holds(state_routes):
    concrete = {path for path in state_routes if "{" not in path}
    assert {path for path in concrete if gated(path)} == {path for path, (kind, _why) in ROUTES.items() if kind == GATED and "{" not in path}
