"""The packages' public entries the engine's v1 handlers call (engine SDK inside track I1; the PM's decision
2026-12-21): each lifted out of a dashboard handler with NO behaviour change — the old route answers exactly
what the entry gives.

Contracts (one block per entry):
- ``attach.agents()``: every agent target Blackbox can attach to, as ``/api/attach-targets`` lists them (a
  Hermes and an OpenClaw row even when neither is found, with the reason); ``attach.AgentRescan`` is the
  sweep the dashboard and the engine run;
- ``ruleset.lookup_value(value)``: what the threat graph says about one exact value — the IOC types it can be
  (a domain, an address, a URL…) or a package ``eco:name@version`` — through the compiled ruleset (the live
  lookup first, the compiled rules after); "could not tell" is said, never read as clean; a value that is
  none of these could not be told, without a lookup;
- ``sync.start_background(load_config, ruleset)`` starts the verified-graph sync in a lowered-priority child
  process and never two at once (``busy``); ``/api/sync`` answers what it gives. ``sync.threat_status(cfg)``:
  the local graph's state from the sync's own record — only ``done`` is ``synced`` (LES-159), a running sync is
  ``syncing``, a failed one ``unavailable``, none ``unknown`` — with the rule counts.
"""

from __future__ import annotations

import pytest

from tests.waiting import wait_until

from _blackbox_loader import load_blackbox


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    (tmp_path / "bb").mkdir()
    from _dashboard_token import dashboard_client
    app = load_blackbox("dashboard.server").create_app()
    return dashboard_client(app, base_url="http://127.0.0.1:9700")   # never `with` (LES-PENDING-c7e5f0); reads need the token


# -- attach ---------------------------------------------------------------------------------------------------
def test_attach_agents_lists_both_kinds_even_when_none_is_found(monkeypatch):
    attach = load_blackbox("attach")
    monkeypatch.setattr(attach, "attach_all", lambda **_: {})
    rows = attach.agents()
    assert [(row["kind"], row["available"], bool(row["disabled_reason"])) for row in rows] == [
        ("hermes", False, True), ("openclaw", False, True)]


def test_attach_agents_marks_each_found_target(monkeypatch):
    attach = load_blackbox("attach")
    found = {"hermes": [{"kind": "hermes", "target": "/h"}], "openclaw": [{"kind": "openclaw", "target": "", "error": "x"}]}
    monkeypatch.setattr(attach, "attach_all", lambda hermes=True, openclaw=True, **_: {
        key: [dict(row) for row in rows] for key, rows in found.items() if (hermes if key == "hermes" else openclaw)})
    monkeypatch.setattr(attach, "is_protected", lambda row: row["target"] == "/h")
    rows = attach.agents()
    assert [(row["kind"], row["protected"], row["available"]) for row in rows] == [
        ("hermes", True, True), ("openclaw", False, False)]
    assert rows[1]["disabled_reason"] == "x"


def test_the_attach_targets_route_answers_what_the_entry_gives(client, monkeypatch):
    attach = load_blackbox("attach")
    monkeypatch.setattr(attach, "attach_all", lambda **_: {})
    assert client.get("/api/attach-targets").json() == {"targets": attach.agents()}


# -- ruleset ------------------------------------------------------------------------------------------------
class _Rules:
    """A ruleset standing in for the compiled one: the identifiers it has rules for, and its outcome."""

    def __init__(self, rules, outcome="hit"):
        self.rules, self.outcome, self.asked = rules, outcome, []

    def _answer(self, keys):
        live = load_blackbox("ruleset").live
        found = {key: self.rules[key] for key in keys if key in self.rules}
        return live.LookupAnswer(found, self.outcome if found or self.outcome == live.COULD_NOT_TELL else live.CLEAN)

    def ioc_rules(self, identifiers):
        self.asked.append(list(identifiers))
        return self._answer(identifiers)

    def dependency_rules(self, candidates):
        self.asked.append(list(candidates))
        ids = load_blackbox("kernel.threat_ids")
        return self._answer([ids.dependency_key(*candidate) for candidate in candidates])

    def package_rules(self, packages):
        """A bare name is also asked as a package in every ecosystem (any version): these stand-ins list none."""
        self.asked.append(list(packages))
        return self._answer([])


def _with_rules(monkeypatch, rules):
    ruleset = load_blackbox("ruleset")
    monkeypatch.setattr(ruleset, "get", lambda config=None: rules)
    return ruleset


def test_a_listed_domain_is_found_with_its_rule(monkeypatch):
    ids = load_blackbox("kernel.threat_ids")
    key = ids.ioc_identifier("domain", "Evil.Example")
    ruleset = _with_rules(monkeypatch, _Rules({key: {"title": "a drainer", "severity": "critical"}}))
    answer = ruleset.lookup_value("evil.example")
    assert answer.found and answer.outcome == "hit" and answer.identifier == key
    assert answer.rule["title"] == "a drainer"


def test_a_package_is_looked_up_as_a_dependency(monkeypatch):
    ids = load_blackbox("kernel.threat_ids")
    key = ids.dependency_key("npm", "left-pad", "1.3.0")
    ruleset = _with_rules(monkeypatch, _Rules({key: {"title": "malware"}}))
    answer = ruleset.lookup_value("npm:left-pad@1.3.0")
    assert answer.found and answer.rule["title"] == "malware"


def test_could_not_tell_is_said_never_clean(monkeypatch):
    live = load_blackbox("ruleset").live
    ruleset = _with_rules(monkeypatch, _Rules({}, outcome=live.COULD_NOT_TELL))
    answer = ruleset.lookup_value("evil.example")
    assert not answer.found and answer.outcome == live.COULD_NOT_TELL


def test_a_value_that_is_no_indicator_could_not_be_told_without_a_lookup(monkeypatch):
    rules = _Rules({})
    ruleset = _with_rules(monkeypatch, rules)
    answer = ruleset.lookup_value("   ")
    assert not answer.found and answer.outcome == "could-not-tell" and rules.asked == []



@pytest.mark.parametrize("value", ["https://user@evil.example/x", "mailto:bob@evil.example"])
def test_a_value_with_an_at_sign_and_no_package_ecosystem_is_never_read_as_a_package(monkeypatch, value):
    """Review of the I1 lookup: "word:x@y" was read as a package of ecosystem "word", so a listed URL with a user part
    was looked up as a package. Only a real ecosystem makes a package."""
    rules = _Rules({})
    ruleset = _with_rules(monkeypatch, rules)
    ruleset.lookup_value(value)
    assert not any(isinstance(asked[0], tuple) for asked in rules.asked if asked)   # never asked as a dependency


def test_a_value_too_long_to_read_whole_could_not_be_told_and_is_not_looked_up(monkeypatch):
    """Review of the I1 lookup: a long value was cut and its first part looked up, an answer about another value."""
    live = load_blackbox("ruleset").live
    rules = _Rules({})
    ruleset = _with_rules(monkeypatch, rules)
    answer = ruleset.lookup_value("evil.example/" + "a" * load_blackbox("ruleset.value_lookup").MAX_VALUE_CHARS)
    assert answer.outcome == live.COULD_NOT_TELL and answer.reason and rules.asked == []


def test_a_value_the_graph_can_not_hold_says_why(monkeypatch):
    ruleset = _with_rules(monkeypatch, _Rules({}))
    assert ruleset.lookup_value("not a value of any kind").reason


# -- sync ----------------------------------------------------------------------------------------------------
class _Counts:
    def __init__(self, public=7):
        self.public = public

    def graph_count(self, source):
        return self.public if source == "public" else 0

    def counts(self):
        return {"dependency": self.public}


class _RulesetModule:
    def __init__(self, rs):
        self.rs = rs

    def peek(self, _cfg):
        return self.rs


def test_a_background_sync_starts_once_and_says_busy_while_it_runs(monkeypatch):
    import threading
    sync = load_blackbox("sync")
    release, started = threading.Event(), threading.Event()

    def child(argv, **_):
        started.set()
        release.wait(10)
        return type("Done", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(sync.background.subprocess, "run", child)
    try:
        first = sync.start_background(lambda: object(), _RulesetModule(_Counts()))
        assert first == {"ok": True, "started": True, "busy": False} and started.wait(10)
        assert sync.start_background(lambda: object(), _RulesetModule(_Counts())) == {"ok": True, "started": False, "busy": True}
    finally:   # the sync ends and lets go of its lock before the next test reads the state (review of I1)
        release.set()
        wait_until(lambda: not sync.background.LOCK.locked(), timeout=10)


def test_the_sync_route_answers_what_the_entry_gives(client, monkeypatch):
    sync = load_blackbox("sync")
    monkeypatch.setattr(sync, "start_background", lambda load_config, ruleset_mod: {"ok": True, "started": False, "busy": True})
    assert client.post("/api/sync", headers={"X-Blackbox-Token": client.app.state.change_token}).json() == {
        "ok": True, "started": False, "busy": True}


@pytest.mark.parametrize(("record", "expected"), [
    ({"status": "done", "updated_at": 123.0}, ("synced", 123.0)),
    ({"status": "running"}, ("syncing", None)),
    ({"status": "failed"}, ("unavailable", None)),
    ({"status": "partial"}, ("behind", None)),
    ({}, ("unknown", None)),
    ({"status": "done", "updated_at": "not a time"}, ("synced", None)),   # review of I1: an odd value never raises
])
def test_threat_status_says_synced_only_when_the_sync_is_done(monkeypatch, record, expected):
    sync = load_blackbox("sync")
    monkeypatch.setattr(sync.state, "read_for_graph", lambda _graph: record)
    cfg = type("Cfg", (), {"context_graph_id": "g"})()
    status = sync.threat_status(cfg, _RulesetModule(_Counts(public=7)))
    assert (status.state, status.last_sync) == expected and status.verified_rules == 7


# -- shields -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("entry", "args", "expected"), [
    ("permissions_view", {"agent": "codex"}, ("file-shield", "GET", "permissions", {"agent": "codex"})),
    ("set_permission", {"body": {"permission": "network", "mode": "block"}},
     ("file-shield", "POST", "permission-set", {"permission": "network", "mode": "block"})),
    ("permission_requests", {}, ("file-shield", "GET", "permission-requests", {})),
    ("answer_permission", {"body": {"id": "r-1", "choice": "once"}},
     ("file-shield", "POST", "permission-answer", {"id": "r-1", "choice": "once"})),
    ("ssh_status", {}, ("network-shield", "GET", "ssh-access", {})),
    ("freeze_status", {}, ("network-shield", "GET", "freeze", {})),
])
def test_each_shield_entry_is_the_endpoint_the_dashboard_calls(monkeypatch, entry, args, expected):
    shields = load_blackbox("shields")
    called = []

    def fake(shield_id, method, name, context, data):
        called.append((shield_id, method, name, data))
        assert context.ask_assistant is not None and context.network_indicators() is None
        return {"answered": name}

    monkeypatch.setattr(shields.front, "call_api", fake)
    assert getattr(shields, entry)(**args) == {"answered": expected[2]}
    assert called == [expected]


def test_an_agents_ask_goes_through_the_permission_stores_ask_and_answers_the_open_request(monkeypatch):
    shields = load_blackbox("shields")
    asked, open_rows = [], []

    def ask(permission, agent, instance, folder, what, pid=0, even_on_allow=False, claim=""):
        asked.append((permission, agent, instance, folder, what, pid, claim))
        open_rows.append({"id": "r-1", "agent": agent, "permission": permission, "instance": instance})

    monkeypatch.setattr(shields.front.permissions, "ask", ask)
    monkeypatch.setattr(shields.front, "permission_requests", lambda: {"requests": [
        {"id": "r-0", "agent": "claude-code", "permission": "network", "instance": ""}, *open_rows]})
    assert shields.request_permission("network", agent="codex", what="fetch the docs", pid=42).id == "r-1"
    # The agent's text is its claim, never Blackbox's ``what`` (review, security 9).
    assert asked == [("network", "codex", "", "", "", 42, "fetch the docs")]
    monkeypatch.setattr(shields.front.permissions, "ask", lambda *a, **k: False)
    assert shields.request_permission("docker", agent="codex", what="build") is None   # not on ask: nobody asked


def test_every_endpoint_the_front_calls_is_served_by_the_real_shield():
    """The faked call_api above can not see a renamed endpoint: the real shields' API tables must serve each one."""
    shields = load_blackbox("shields")
    wanted = {(shields.front.FILES, "GET", "permissions"), (shields.front.FILES, "POST", "permission-set"),
              (shields.front.FILES, "GET", "permission-requests"), (shields.front.FILES, "POST", "permission-answer"),
              (shields.front.NETWORK, "GET", "ssh-access"), (shields.front.NETWORK, "GET", "freeze")}
    for shield_id, method, name in wanted:
        api = shields.get(shield_id).api
        assert name in (api.reads if method == "GET" else api.writes), (shield_id, method, name)


# -- approvals -----------------------------------------------------------------------------------------------
def test_decide_holds_a_weakening_change_and_applies_it_once_when_approved():
    """``approvals.decide``: a change that turns protection down is held; once the person approved exactly it, the
    same change applies ONCE; a change with no reasons applies at once; a bad one is refused."""
    approvals = load_blackbox("approvals")
    store = approvals.Approvals()
    current = approvals.Current(settings={"mode": "block"})
    body = b'{"mode": "audit"}'
    first = approvals.decide("/api/settings", {"mode": "audit"}, body, store, current)
    assert first.outcome == approvals.decision.HELD and first.reasons and store.waiting() == [first.held]
    assert store.approve_confirmed(first.held.id)
    assert approvals.decide("/api/settings", {"mode": "audit"}, body, store, current).outcome == approvals.decision.APPLY
    again = approvals.decide("/api/settings", {"mode": "audit"}, body, store, current)
    assert again.outcome == approvals.decision.HELD   # the approval was used once
    stronger = approvals.decide("/api/settings", {"mode": "block"}, b'{"mode": "block"}', store, current)
    assert stronger.outcome == approvals.decision.APPLY
    assert approvals.decide("/api/settings", {"mode": "sideways"}, b"{}", store, current).outcome == approvals.decision.REFUSED
