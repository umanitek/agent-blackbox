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
* ``OWN_DATA`` — the person's own data or session (a privacy right, a test notification), no protection;
* ``IN_HANDLER`` — an old route whose handler asks the engine, which holds it through the approvals store as v1's does;
* ``OPEN`` — a known finding not fixed yet, named by its record, so it is never forgotten;
* ``V1`` — a ``/api/v1`` route: its caller is decided per request by the v1 scope resolver (an agent changes
  nothing but its own ask; a change that can lower protection is held for the person in its handler, through the
  approvals store — engine SDK P4b); a route the engine does not serve yet answers 501.

A route that appears without a class fails here: whoever adds it decides which it is.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.approvals import gated
from plugins.blackbox.dashboard import server

GATED, STRENGTHENS, ANSWERS, PROVEN, APPROVAL, OWN_DATA, IN_HANDLER, OPEN, V1 = (
    "gated", "strengthens", "answers", "proven", "approval", "own-data", "in-handler", "open", "v1")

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
    "/api/v1/hooks/event": (PROVEN, "the same handler as /api/agent-hooks/event (v1 delegates it): DEC-144 the same"),
    **{f"/api/v1/helper/reports/{what}": (PROVEN, "the root helper's report, answered by its shield endpoint: "
                                                   "recorded only with the helper key's v2 signature (helper_link)")
       for what in ("network", "files", "system", "incident")},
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
    "/api/notifications/lease": (IN_HANDLER, "which process shows notifications: a program the person did not confirm is held"),
    "/api/notifications/delivered": (IN_HANDLER, "passing notifications nobody has shown is held"),
    "/api/v1/notifications/allow": (OWN_DATA, "asks the system for permission to notify (owner only, DEC-298)"),
    "/api/v1/notifications/test": (OWN_DATA, "sends a test notification (owner only)"),
    "/api/v1/notifications/lease": (V1, "which process shows notifications: held for the person (owner only)"),
    "/api/v1/notifications/delivered": (V1, "passes unshown notifications: held for the person (owner only)"),
    "/api/agent-model/nous": (OWN_DATA, "starts the person's own sign-in in their browser"),
    "/api/agent-model/nous/cancel": (OWN_DATA, "cancels that sign-in"),
    "/api/agent-model/key": (OPEN, "private security finding (2026-12-13): a token holder can replace the agent's API key "
                                   "with one for an account it controls (the agent's conversations go there)"),
    "/api/agent-model/model": (OPEN, "same finding: changes the agent's model"),
    "/api/agent-model/recommended": (OPEN, "same finding: changes the agent's model"),
    "/api/agent-model/disconnect": (OPEN, "same finding: signs the agent out"),
    "/api/v1/check": (ANSWERS, "the engine's verdict on one action; recorded nothing as anyone's (engine SDK)"),
    "/api/v1/asks": (V1, "an agent's own ask for a permission; the person answers it"),
    "/api/v1/asks/{id}/answer": (V1, "the owner answers an ask; allowing is held for the person"),
    "/api/v1/approvals/{id}/challenge": (V1, "blackbox approve's one-time challenge for one held change (owner only)"),
    "/api/v1/approvals/{id}/confirm": (V1, "approved only when root wrote the challenge (approvals.terminal.proved)"),
    "/api/v1/approvals/{id}/answer": (V1, "a paired companion key's signed answer (waits for the TOFU record, S4)"),
    "/api/v1/pairing": (V1, "the companion app pairs a key: proved by the key in force, else held for the person "
                            "(the same decision as /api/companion/approvals/pair)"),
    "/api/v1/permissions": (V1, "tightening applies; loosening is held for the person"),
    "/api/v1/protection": (V1, "the person's Stop is held for them; Start applies at once"),
    "/api/v1/threats/accept-listing": (V1, "believing a smaller verified listing: always held for the person"),
    "/api/v1/agents/{id}/forget": (V1, "re-trusting a developer's own agent: always held for the person"),
    # the File Shield page and its permissions card (engine SDK A2): owner only; a loosening is held for the person
    "/api/v1/shields/file-shield/protected": (V1, "protecting one more file or folder: applies at once (stricter)"),
    "/api/v1/shields/file-shield/protected/remove": (V1, "stopping protecting an item: always held for the person"),
    "/api/v1/shields/file-shield/sandbox/open": (V1, "relaunching an editor inside the sandbox (stricter)"),
    # the Network Shield page (A4): each judged by Network Shield's own judges (ShieldApi.weakening) through approvals
    "/api/v1/shields/network-shield/ssh/settings": (V1, "lowering SSH access is held; removing an entry not in force applies"),
    "/api/v1/shields/network-shield/ssh/keys/approve": (V1, "letting a key log in: always held for the person"),
    "/api/v1/shields/network-shield/ssh/keys/unapprove": (V1, "taking back the person's own approval (stricter)"),
    "/api/v1/shields/network-shield/ssh/keys/remove": (V1, "removing a key from authorized_keys (stricter)"),
    "/api/v1/shields/network-shield/freeze": (V1, "freezing at the trusted level: the owner's, at once (it tightens)"),
    "/api/v1/shields/network-shield/freeze/lift": (V1, "lifting a freeze in force: held for the person (or the organisation's code)"),
    "/api/v1/shields/network-shield/lists/accept-size": (V1, "believing a public list's smaller size: always held"),
    "/api/v1/shields/network-shield/remote/settings": (V1, "unlocking or switching the automatic block off is held"),
    "/api/v1/shields/network-shield/remote/unblock": (V1, "unblocking an address: always held for the person"),
    "/api/v1/shields/network-shield/remote/block": (V1, "refusing an address inbound for some minutes (stricter, at once)"),
    "/api/v1/shields/network-shield/remote/sessions/end": (V1, "ending a live remote session (stricter, at once)"),
    "/api/v1/shields/network-shield/posture/fix": (V1, "a one-click fix at once; undoing a wanted fix is held for the person"),
    "/api/v1/shields/network-shield/posture/refresh": (V1, "asks the helper for a fresh posture look: records nothing"),
    "/api/v1/shields/network-shield/tamper-guard": (V1, "on at once; off while it is on is held for the person"),
    "/api/v1/shields/{id}/addition": (V1, "a change through an add-on's addition: held when it weakens"),
    "/api/v1/agents/protect-all": (V1, "protecting every agent, now and later: applies at once (stricter)"),
    "/api/v1/permissions/clear": (V1, "removing a rule: held when it blocked or asked (the judge's permission-clear)"),
    "/api/v1/permissions/folders": (V1, "setting a folder rule: a widening (none -> read) is held (the judge's folder-set)"),
    "/api/v1/permissions/folders/clear": (V1, "removing a folder rule: held for the person"),
    "/api/v1/permissions/open-places": (V1, "accepting a place this machine can not close as open: held"),
    "/api/v1/permissions/open-places/clear": (V1, "closing an accepted place again: applies at once (stricter)"),
    "/api/v1/permissions/restart-needed/stop": (V1, "stopping the person's running agent: held for them"),
    "/api/v1/agents/{id}/protection": (V1, "protecting an agent; switching it off is held for the person"),
    "/api/v1/agents/coverage/{id}/hooks": (V1, "installing a coding agent's hooks; removing them is held (the old switch's judge)"),
    "/api/v1/agents/rescan": (V1, "looks for agents again (only adds protection)"),
    "/api/v1/threats/sync": (V1, "fetches the verified graph again (only adds protection)"),
    "/api/v1/settings": (V1, "lowering protection is held for the person"),
    "/api/v1/settings/prompt-text/delete": (V1, "the person's right to delete their kept prompt text, as the dashboard's "
                                                "OWN_DATA route: no protection, the findings and audit trail stay"),
    "/api/v1/shields/{id}/settings": (V1, "a shield's switch and settings: turning protection down is held (the Save's judge)"),
    "/api/v1/{rest:path}": (V1, "an unknown v1 path: the 404 envelope"),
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
