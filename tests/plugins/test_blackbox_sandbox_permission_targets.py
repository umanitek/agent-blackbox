"""A rule may name ONE target of a permission: one ssh host, one keychain item (DEC-257, part 4 of the 1.9.1 everyday
sandbox: "one prompt per new kind of action").

* a rule for one target decides that target only: allowing ``github.com`` for Claude Code opens no other host, and no
  rule without a target is changed by it;
* the most specific scope still wins, the agent and project first: a block for Claude Code everywhere is not undone by
  an every-agent allow of one host;
* the two permissions are not offered until what enforces them reads their rules (the proxy for a host, the
  ``security`` stand-in for an item); the ``offered`` fixture switches them on to test the rules themselves;
* only a permission that takes targets accepts one, and only in its one canonical spelling (refused otherwise, LES-105);
* the approval gate's judge sees a loosening on ANY single target: allowing one host, clearing a host's block,
  swapping one allowed host for another; blocking a host, or removing an allow, is a tightening and waits for nobody.
"""

from __future__ import annotations

import dataclasses

import pytest

from plugins.blackbox import approvals
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.shields.files import api
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import BY_ID, Mode, Rule, Scope, Settings, answers, grants, judge, requests, section

SSH = "ssh-hosts"
ITEMS = "keychain-items"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    return real


@pytest.fixture(autouse=True)
def offered(monkeypatch):
    """Both targeted permissions controllable, in every copy the code reads (the catalogue's tuple and its index)."""
    patched = tuple(dataclasses.replace(each, controllable=True, note="") if each.targets else each for each in permissions.PERMISSIONS)
    monkeypatch.setattr(judge, "PERMISSIONS", patched)
    for each in patched:
        monkeypatch.setitem(BY_ID, each.id, each)


def test_neither_targeted_permission_is_offered_before_what_enforces_it_reads_its_rules(monkeypatch):
    monkeypatch.undo()
    for each in (SSH, ITEMS):
        assert not BY_ID[each].controllable and "next release" in BY_ID[each].note
        errors: list[str] = []
        section.parse({"permissions": [{"permission": each, "mode": "allow"}]}, errors)
        assert errors


@pytest.fixture
def entry(monkeypatch):
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": [], "sandboxed": ["claude-code", "codex"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)

    def persist(updates):
        state.update(updates)
        return True

    monkeypatch.setattr(kernel_settings, "_persist", persist)
    return state


def _host(mode, target, agent="claude-code"):
    return Rule(SSH, mode, Scope(agent=agent), target=target)


def test_the_targeted_permissions_take_a_host_and_an_item_and_are_asked_by_default():
    assert BY_ID[SSH].targets == "host" and BY_ID[ITEMS].targets == "item"
    assert BY_ID[SSH].default is Mode.ASK and BY_ID[ITEMS].default is Mode.ASK
    assert all(not each.targets for each in permissions.PERMISSIONS if each.id not in (SSH, ITEMS))


def test_a_rule_for_one_host_decides_that_host_only():
    settings = Settings((_host(Mode.ALLOW, "github.com"),))
    ssh = BY_ID[SSH]
    assert settings.mode(ssh, "claude-code", "/", "github.com") is Mode.ALLOW
    assert settings.mode(ssh, "claude-code", "/", "gitlab.com") is Mode.ASK
    assert settings.mode(ssh, "claude-code", "/") is Mode.ASK            # the permission as a whole is unchanged
    assert settings.mode(ssh, "codex", "/", "github.com") is Mode.ASK    # this agent type only
    assert settings.strictest_mode(ssh, "/") is Mode.ASK


def test_a_block_for_the_agent_is_not_undone_by_an_every_agent_allow_of_one_host():
    settings = Settings((Rule(SSH, Mode.BLOCK, Scope(agent="claude-code")), _host(Mode.ALLOW, "github.com", agent="")))
    assert settings.mode(BY_ID[SSH], "claude-code", "/", "github.com") is Mode.BLOCK
    assert settings.mode(BY_ID[SSH], "codex", "/", "github.com") is Mode.ALLOW


def _parsed(rows):
    errors: list[str] = []
    return section.parse({"permissions": rows}, errors), errors


def test_a_target_is_read_back_as_written_and_two_hosts_are_two_rules():
    rows = [{"permission": SSH, "mode": "allow", "agent": "claude-code", "target": "github.com"},
            {"permission": SSH, "mode": "block", "agent": "claude-code", "target": "10.0.0.7"},
            {"permission": ITEMS, "mode": "allow", "agent": "codex", "target": "read/generic/Docker Credentials"}]
    settings, errors = _parsed(rows)
    assert errors == [] and len(settings.rules) == 3
    assert section.as_section(settings)["permissions"] == rows


@pytest.mark.parametrize("row", [
    {"permission": "open-apps", "mode": "allow", "target": "Safari"},          # takes no target
    {"permission": SSH, "mode": "allow", "target": "GitHub.com"},              # not the canonical spelling
    {"permission": SSH, "mode": "allow", "target": "github.com."},
    {"permission": SSH, "mode": "allow", "target": "git hub"},
    {"permission": SSH, "mode": "allow", "target": ""},
    {"permission": SSH, "mode": "allow", "target": 7},
    {"permission": ITEMS, "mode": "allow", "target": "read/generic/ padded"},
    {"permission": ITEMS, "mode": "allow", "target": "Docker Credentials"},           # no action and kind (B1)
    {"permission": ITEMS, "mode": "allow", "target": "copy/generic/x"},
    {"permission": ITEMS, "mode": "allow", "target": "read/other/x"},
    {"permission": ITEMS, "mode": "allow", "target": "read/generic/line\nbreak"},
    {"permission": ITEMS, "mode": "allow", "target": "x" * 300},
])
def test_a_target_in_any_other_spelling_or_on_another_permission_is_refused(row):
    settings, errors = _parsed([row])
    assert errors and settings.rules == ()


def test_one_rule_per_permission_scope_and_target():
    row = {"permission": SSH, "mode": "allow", "target": "github.com"}
    _settings, errors = _parsed([row, {**row, "mode": "block"}])
    assert errors


@pytest.mark.parametrize("before, after", [
    ((), (_host(Mode.ALLOW, "github.com"),)),                                         # one host allowed
    ((_host(Mode.BLOCK, "github.com"),), ()),                                         # a host's block cleared: back to ask
    ((_host(Mode.ALLOW, "github.com"),), (_host(Mode.ALLOW, "evil.example"),)),       # one allowed host swapped for another
    ((Rule(SSH, Mode.BLOCK, Scope(agent="claude-code")),), (Rule(SSH, Mode.BLOCK, Scope(agent="claude-code")),
                                                           _host(Mode.ASK, "github.com"))),   # one host asked under a block
])
def test_the_judge_sees_a_loosening_on_any_single_target(before, after):
    reasons = judge.loosened(Settings(before), Settings(after))
    assert reasons
    named = after[-1].target if after else before[-1].target
    assert any(named in str(reason) for reason in reasons), reasons


@pytest.mark.parametrize("before, after", [
    ((), (_host(Mode.BLOCK, "github.com"),)),
    ((_host(Mode.ALLOW, "github.com"),), ()),
    ((_host(Mode.ALLOW, "github.com"), _host(Mode.ALLOW, "gitlab.com")), (_host(Mode.ALLOW, "github.com"),)),
])
def test_blocking_a_host_or_removing_an_allow_is_a_tightening(before, after):
    assert judge.loosened(Settings(before), Settings(after)) == []


def _gate(name, body):
    return approvals.reasons(f"/api/shields/file-shield/api/{name}", body, approvals.Current())


def test_the_endpoints_take_a_target_and_the_gate_holds_its_allow(entry):
    allow = {"permission": SSH, "mode": "allow", "agent": "claude-code", "target": "github.com"}
    assert any("github.com" in str(reason) for reason in _gate("permission-set", allow))
    api.API.writes["permission-set"](None, {**allow, "mode": "block"})
    assert entry["agent_sandbox"]["permissions"] == [{**allow, "mode": "block"}]
    clear = {"permission": SSH, "agent": "claude-code", "target": "github.com"}
    assert _gate("permission-clear", clear)                       # back from block to ask: the person confirms
    with pytest.raises(Exception):
        api.API.writes["permission-set"](None, {**allow, "mode": "block", "target": "GitHub.com"})


def test_a_whole_section_write_with_a_new_host_allow_is_held(entry):
    raw = {"permissions": [{"permission": SSH, "mode": "allow", "agent": "claude-code", "target": "github.com"}]}
    assert any("github.com" in str(reason) for reason in judge.section_weakening(raw))


# -- asking for one target: the request, the answer, the broker -------------------------------------------------------


@pytest.fixture
def fresh():
    requests.reset()
    grants.reset()
    yield
    requests.reset()
    grants.reset()


def _decide(target, agent="claude-code", instance="s-1"):
    return permissions.broker_decision(ITEMS, agent, instance, "/", f"security find-generic-password -s {target}", target=target)


def test_one_open_request_per_target_and_a_deny_cools_that_target_only(entry, fresh):
    assert _decide("read/generic/Docker Credentials") == permissions.WAITING
    assert _decide("read/generic/Docker Credentials") == permissions.WAITING      # the same request, not a second one
    assert _decide("read/generic/npm token") == permissions.WAITING               # another item is another question
    waiting = {each.target: each for each in requests.pending()}
    assert set(waiting) == {"read/generic/Docker Credentials", "read/generic/npm token"}
    api.API.writes["permission-answer"](None, {"id": waiting["read/generic/npm token"].id, "choice": "keep-blocked"})
    assert _decide("read/generic/npm token") == permissions.REFUSED
    assert requests.state("s-1", ITEMS, "read/generic/Docker Credentials") == requests.OPEN


def test_allowing_one_item_for_the_agent_type_writes_a_rule_for_that_item_only(entry, fresh):
    _decide("read/generic/Docker Credentials")
    [request] = requests.pending()
    body = {"id": request.id, "choice": "agent"}
    assert any("read/generic/Docker Credentials" in str(reason) for reason in answers.weakening(body))
    api.API.writes["permission-answer"](None, body)
    assert entry["agent_sandbox"]["permissions"] == [{"permission": ITEMS, "mode": "allow", "agent": "claude-code",
                                                      "target": "read/generic/Docker Credentials"}]
    assert _decide("read/generic/Docker Credentials") == permissions.ALLOWED
    assert _decide("read/generic/npm token") == permissions.WAITING
    assert _decide("read/generic/Docker Credentials", agent="codex", instance="s-2") == permissions.WAITING


def test_a_request_for_one_target_says_which_one(entry, fresh):
    _decide("read/generic/Docker Credentials")
    [row] = api.API.reads["permission-requests"](None, {})["requests"]
    assert row["target"] == "read/generic/Docker Credentials"
    assert "reading the keychain item “Docker Credentials”" in row["text"]   # the person's words, never the spelling


def test_a_permission_not_offered_yet_is_answered_once_or_denied_never_for_good(monkeypatch, fresh):
    monkeypatch.undo()
    request = requests.raise_request(ITEMS, "claude-code", "s-1", "", "security find-generic-password -s x", target="read/generic/x")
    assert answers.choices(request) == ["once", "keep-blocked"]
