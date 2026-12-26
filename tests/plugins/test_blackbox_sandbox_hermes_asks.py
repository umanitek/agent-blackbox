"""The Hermes agent is asked only what an answer can change (BB-355, BB-LINUX-172).

Live rounds, macOS and Linux: "Allow once" on a Hermes ask did nothing, it was refused again and asked again. Two causes:
* a permission the sandbox profile holds is allowed once by a profile the agent's NEXT START takes. Hermes starts a shell of
  its own at each session (its environment snapshot), and that one took it, never the command the person allowed;
* a bare refusal of ``open -a App`` carries no request a go-between could run, so no answer reaches Hermes' next try.
Contracts: no "Allow once" for the first kind (the lasting answers work, and stay), no ask for the second; the other agents
keep both.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.kernel.agent_hosts import HERMES_ID
from plugins.blackbox.shields.files import alerts, sandbox
from plugins.blackbox.shields.files.sandbox.permissions import RETRY_NOW, RETRY_RESTART, answers, catalogue, requests
from plugins.blackbox.shields.files.sandbox.permissions.model import Mode, Route
from plugins.blackbox.shields.shield_api import ShieldApiError


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "shop").mkdir()
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": [HERMES_ID, "claude-code"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    requests.reset()
    yield real
    requests.reset()


def _refused(kind: str, agent: str, home) -> list:
    sandbox.on_refusal(kind, "", agent, f"{agent}-1", str(home / "shop"))
    return [each for each in requests.pending() if each.agent == agent]


def test_hermes_is_not_offered_allow_once_for_what_its_profile_holds(home):
    [request] = _refused(catalogue.KIND_TOOL_FOLDER, HERMES_ID, home)
    shown = answers.row(request)
    assert [each["label"] for each in shown["answers"]] == ["Allow for Hermes agent", "Allow for every agent", "Deny"]
    assert shown["default"] == "agent"
    with pytest.raises(ShieldApiError):   # an older client that still sends it is told, never answered "done"
        answers.answer({"id": request.id, "choice": "once"}, act=lambda _request: None)
    assert requests.get(request.id) is not None


@pytest.mark.parametrize("agent", [HERMES_ID, "claude-code"])
def test_the_notification_names_no_answer_the_person_may_not_find(home, agent):
    """It is the first thing the person reads, and it promised "allow it once" to a Hermes ask that has no such answer."""
    [request] = _refused(catalogue.KIND_TOOL_FOLDER, agent, home)
    [alert] = [each for each in alerts.alerts() if each["kind"] == "permission-request"]
    said = alert["text"].lower()
    assert "open blackbox to answer" in said
    assert "once" not in said or "once" in answers.choices(request)
    assert "always here" not in said   # no screen offers it (``answers.offered``)


def test_the_lasting_answer_lets_hermes_through(home):
    [request] = _refused(catalogue.KIND_TOOL_FOLDER, HERMES_ID, home)
    answers.answer({"id": request.id, "choice": "agent"}, act=sandbox.act_on)
    assert "tool-folders" in sandbox.permissions.allowances(sandbox.permissions.current(), HERMES_ID, str(home / "shop")).lifted


@pytest.mark.parametrize("kind", [catalogue.KIND_OPEN_APP, catalogue.KIND_APP_DRIVER])
def test_hermes_is_not_asked_about_a_refusal_no_answer_changes(home, kind):
    assert _refused(kind, HERMES_ID, home) == []
    assert sandbox.retry_route(kind, HERMES_ID, str(home / "shop")) == ""   # nor told that someone is asked


def test_the_other_agents_keep_both(home):
    [folders] = _refused(catalogue.KIND_TOOL_FOLDER, "claude-code", home)
    assert answers.choices(folders)[0] == "once"
    assert len(_refused(catalogue.KIND_OPEN_APP, "claude-code", home)) == 2
    assert sandbox.retry_route(catalogue.KIND_OPEN_APP, "claude-code", str(home / "shop")) == RETRY_NOW
    for kind, goes_on in ((catalogue.KIND_TOOL_FOLDER, RETRY_RESTART), (catalogue.KIND_SIGNAL, RETRY_NOW)):   # Hermes, still asked
        assert sandbox.retry_route(kind, HERMES_ID, str(home / "shop")) == goes_on


def test_every_profile_permission_a_refusal_asks_for_has_a_lasting_answer():
    """Without one, Hermes would be asked with "Deny" as the only answer."""
    asked = [each for each in catalogue.PERMISSIONS if each.refusal_kinds and each.route is Route.PROFILE]
    assert asked and all(Mode.ALLOW in each.modes for each in asked)
