"""An install that names no version of a package with listed versions is flagged, never silent and never stopped (BB-315).

The verified graph lists only certain versions of some packages. Pinned to one of them the install was refused; with no
version (or a tag, or a range Blackbox can not evaluate) nothing was said, though the newest release may be a listed one.

It only flags, in Block mode too: 37 of 206 well-known packages have a listed version in their past (react, chalk, axios),
and no check sees which version is fetched. A version that is named is judged as before.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from test_blackbox_live_fallback import INDEXED, _Failing, _Node
from test_blackbox_live_lookup import CG, GRAPHS, SCOPE, FakeStore

from plugins.blackbox import detection, overrides
from plugins.blackbox import ruleset as ruleset_mod
from plugins.blackbox.guard import hooks as guard_hooks
from plugins.blackbox.kernel import constants, threat_ids
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import settings as kernel_settings
from plugins.blackbox.kernel.threat_ids import package_rules
from plugins.blackbox.kernel.threat_ids.package_rules import VERSION_UNKNOWN
from plugins.blackbox.notify import wording
from plugins.blackbox.ruleset import Ruleset, live, row_adapters
from plugins.blackbox.ruleset.partitions import rows_from_triples
from plugins.blackbox.shields.files.sandbox import packages
from plugins.blackbox.shields.files.sandbox.packages import managers
from plugins.blackbox.shields.files.sandbox.permissions import grants, requests
from plugins.blackbox.shields.shield_api import ShieldContext


def _rule(key: str, **more) -> dict:
    return {"identifier": f"dep:{key}", "severity": "critical", "name": f"Malware in {key}", "source": "public", "kind": "malware", **more}


LISTED = {key: _rule(key, **more) for key, more in {
    "npm:polymarket-claude-code@0.1.0": {}, "npm:polymarket-claude-code@0.1.1": {}, "npm:wallet-security-checker@2.0.3": {},
    "pypi:solana-cli-py@1.0.0": {}, "npm:everyversion@*": {}, "npm:everyversion@1.0.0": {}, "cargo:badcrate@1.2.3": {},
    "npm:seen@1.0.0": {"source": "community"}, "npm:holey@1.0.0": {"kind": "vulnerability"},
    "npm:oldnews@1.0.0": {"kind": "historical"}, "npm:mild@1.0.0": {"severity": "low"},
    "npm:lifted@*": {}, "npm:lifted@3.0.0": {}, "npm:mixed@1.0.0": {"source": "community"}, "npm:mixed@2.0.0": {},
}.items()}


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """``machine(command, agent=, **settings)``: the verdict on *command* with :data:`LISTED` in force."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(kernel_settings, "_persist", lambda updates: state.update(updates) or True)
    rules = Ruleset(dependency=dict(LISTED))
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: rules)
    requests.reset()
    grants.reset()

    def verdict(command: str, agent: str = "claude-code", mode: str = "block", **settings):
        monkeypatch.setattr(guard_hooks, "_config", lambda: config_mod.BlackboxConfig(mode=mode, report=False, discover=False, **settings))
        return guard_hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(tmp_path), agent=agent)
    verdict.state, verdict.rules = state, rules
    yield verdict
    requests.reset()
    grants.reset()


def _unknown(verdict) -> list[dict]:
    return [row for row in verdict["findings"] if row["matched"] == VERSION_UNKNOWN]


@pytest.mark.parametrize("mode", ["block", "audit"])
@pytest.mark.parametrize("command", [
    "npm install polymarket-claude-code", "npm install polymarket-claude-code@latest", "npm install 'polymarket-claude-code@*'",
    "npm install polymarket-claude-code@next", "npx polymarket-claude-code", "pnpm add wallet-security-checker",
    "npm i is-number wallet-security-checker", "npm install mixed", "npm install seen", "npm install holey", "npm install oldnews",
    "pip install solana-cli-py", "pip install 'solana-cli-py>=0.9'", "pip install 'Solana_CLI.py~=1.0'", "uvx solana-cli-py",
    "pip install 'solana-cli-py==1.*'", "cargo add badcrate", "cargo add badcrate@1"])
def test_an_install_that_could_bring_a_listed_version_is_flagged_and_never_stopped(machine, command, mode):
    verdict = machine(command, mode=mode)
    assert (verdict["decision"], verdict["blocked"], requests.pending()) == ("flag", [], [])
    [row] = _unknown(verdict)
    assert row["severity"] == "medium" and not row["confirmed"] and "exact version" in row["advice"]


def test_the_finding_names_the_listed_versions(machine):
    [row] = _unknown(machine("npm install polymarket-claude-code"))
    assert "0.1.0" in row["evidence"] and "0.1.1" in row["evidence"]


def test_hermes_is_not_stopped_either(machine):
    verdict = machine("npm install polymarket-claude-code", agent="hermes")
    assert verdict["decision"] == "flag" and _unknown(verdict)


@pytest.mark.parametrize("mode", ["block", "audit"])
def test_the_package_broker_follows_the_hook_and_installs_it(machine, mode):
    """A global install is checked again by Blackbox's package broker, which refuses what a threat rule lists."""
    context = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None,
                            tool_call_verdict=lambda tool, args, agent="": guard_hooks.tool_call_verdict(tool, args, agent=agent))

    def broker(name: str) -> str:
        machine("npm ls", mode=mode)   # the mode the broker's own verdict is asked in
        return packages._threat_check(context, managers.parse("npm", ["install", "-g", name]), SimpleNamespace(agent="claude-code"))()

    machine.rules.dependency.update(_record("npm", "several", ["1.0.3", "1.0.4"]))
    assert broker("polymarket-claude-code") == broker("polymarket-claude-code@latest") == broker("several") == broker("several@latest") == ""
    assert "threat rule lists" in broker("several@1.0.4")
    assert "threat rule lists" in broker("polymarket-claude-code@0.1.1")
    assert requests.pending() == []


def _record(eco: str, name: str, versions: list[str]) -> dict:
    """The rule one graph record that lists *versions* becomes, through the real row reader."""
    graph, subject, bb = "urn:g", "urn:t", constants.BLACKBOX_PREDICATES
    [row] = rows_from_triples(graph, [
        (subject, constants.RDF_TYPE, "urn:blackbox:SourceObservation"), (subject, f"{bb}canonicalType", '"package"'),
        (subject, f"{bb}normalizedValue", f'"{eco}:{name}"'), (subject, f"{bb}ecosystem", f'"{eco}"'),
        (subject, f"{bb}packageName", f'"{name}"'), (subject, f"{bb}kind", '"malware"'), (subject, f"{constants.DEFENDER_PREDICATES}severity", '"critical"'),
        (subject, f"{bb}lifecycleStatus", '"active"'),
        (subject, f"{bb}affectedJson", json.dumps(json.dumps([{"versions": versions}])))])
    category, key, rule = row_adapters._row_to_rule(row, "public")
    assert (category, key) == ("dependency", f"{eco}:{name}@*") and rule["affectedVersions"] == versions
    return {key: rule}


@pytest.mark.parametrize("command, blocked", [
    ("npm install several", False), ("npm install several@latest", False), ("npm install 'several@*'", False), ("npx several", False),
    ("pip install severalpy", False), ("pip install 'severalpy>=1'", False),
    ("npm install several@1.0.4", True), ("npm install 'several@^1.0.0'", True), ("pip install severalpy==1.0.4", True)])
def test_a_record_that_lists_several_versions_is_judged_the_same_way(machine, command, blocked):
    machine.rules.dependency.update({**_record("npm", "several", ["1.0.3", "1.0.4"]), **_record("pypi", "severalpy", ["1.0.3", "1.0.4"])})
    verdict = machine(command)
    assert verdict["decision"] == ("block" if blocked else "flag")
    if not blocked:
        [row] = verdict["findings"]
        assert row["matched"] == VERSION_UNKNOWN and "1.0.3, 1.0.4" in row["evidence"]


@pytest.mark.parametrize("several", [False, True], ids=["one version", "several versions"])
@pytest.mark.parametrize("eco, command", [
    ("rubygems", "gem install badone -v {}"), ("rubygems", "gem install -v {} badone"), ("rubygems", "gem install badone -v{}"),
    ("rubygems", "gem install badone --version {}"), ("rubygems", "gem install badone --version={}"),
    ("rubygems", "gem install badone -v '= {}'"), ("rubygems", "gem install badone:{}"),
    ("rubygems", "gem i badone -v {}"), ("rubygems", "gem ins badone:{}"), ("cargo", "cargo +nightly install badone --version {}"),
    ("cargo", "cargo install badone --version {}"), ("cargo", "cargo install badone --version={}"),
    ("cargo", "cargo install badone --vers {}"), ("cargo", "cargo install badone@{}"), ("cargo", "cargo add badone@={}")])
def test_an_exact_version_in_any_spelling_of_gem_and_cargo_is_judged(machine, eco, command, several):
    """The version an option gives was read as no version, and ``@=X`` and ``name:X`` as nothing listed."""
    machine.rules.dependency.update(_record(eco, "badone", ["1.0.3", "1.0.4"]) if several else
                                    {f"{eco}:badone@1.0.4": _rule(f"{eco}:badone@1.0.4")})
    assert machine(command.format("1.0.4"))["decision"] == "block"
    assert machine(command.format("1.0.5"))["findings"] == []


@pytest.mark.parametrize("several", [False, True], ids=["one version", "several versions"])
@pytest.mark.parametrize("listed, written", [("1.0.0", "1"), ("1.0.0", "1.0"), ("1.0", "1.0.0"), ("1", "1.0"), ("1.0.pre", "1.0.0.pre")])
def test_every_spelling_of_one_gem_release_is_the_listed_one(machine, listed, written, several):
    """RubyGems reads ``1``, ``1.0`` and ``1.0.0`` as one version (``Gem::Version#==``)."""
    machine.rules.dependency.update(_record("rubygems", "badone", [listed, "9.9.9"]) if several else
                                    {f"rubygems:badone@{listed}": _rule(f"rubygems:badone@{listed}")})
    assert machine(f"gem install badone -v {written}")["decision"] == "block"
    assert machine(f"gem install badone:{written}")["decision"] == "block"
    assert machine(f"gem i badone -v {written}")["decision"] == "block"


@pytest.mark.parametrize("several", [False, True], ids=["one version", "several versions"])
def test_a_gem_version_that_is_another_release_says_nothing(machine, several):
    machine.rules.dependency.update(_record("rubygems", "badone", ["1.0.4", "2.0.0.pre"]) if several else
                                    {"rubygems:badone@1.0.4": _rule("rubygems:badone@1.0.4")})
    for written in ("1.0", "1", "1.0.40", "2.0.0"):
        assert machine(f"gem install badone -v {written}")["findings"] == [], written


@pytest.mark.parametrize("eco, command", [("rubygems", "gem install badone -v '~> 1.0'"), ("rubygems", "gem i badone -v '~> 1.0'"),
                                          ("cargo", "cargo +nightly install badone --version '^1.0'"), ("rubygems", "gem install 'badone:>=1'"),
                                          ("cargo", "cargo install badone --version '^1'")])
def test_a_range_given_by_such_an_option_is_flagged(machine, eco, command):
    machine.rules.dependency.update(_record(eco, "badone", ["1.0.3", "1.0.4"]))
    verdict = machine(command)
    assert verdict["decision"] == "flag" and [row["matched"] for row in verdict["findings"]] == [VERSION_UNKNOWN]


def test_a_version_such_a_record_does_not_list_says_nothing(machine):
    machine.rules.dependency.update(_record("npm", "several", ["1.0.3", "1.0.4"]))
    assert machine("npm install several@1.0.5")["findings"] == []


def test_an_unread_range_in_a_manifest_is_still_judged_by_such_a_record():
    """A file's range has no version to key on: the protective reading stays there, as it was before BB-315."""
    rules = _record("pypi", "severalpy", ["1.0.3", "1.0.4"])
    assert package_rules.judged(rules, [("pypi", "severalpy", "")]) == [{"pypi:severalpy@*": 0}]


def test_a_whole_package_rule_the_person_switched_off_does_not_hide_a_listed_version(machine):
    assert machine("npm install lifted")["blocked"] == ["dep:npm:lifted@*"]
    overrides.OverrideStore().unblock("dep:npm:lifted@*", "mine")
    after = machine("npm install lifted")
    assert after["decision"] != "block" and _unknown(after)


@pytest.mark.parametrize("command, decision", [
    ("npm install polymarket-claude-code@0.1.1", "block"), ("npm install polymarket-claude-code@0.0.1-security", ""),
    ("npm install polymarket-claude-code@=v0.0.9", ""), ("npm install 'polymarket-claude-code@^0.1.0'", "block"),
    ("npm install 'polymarket-claude-code@^2.0.0'", ""), ("pip install solana-cli-py==1", "block"),
    ("pip install solana-cli-py==2", ""), ("cargo install badcrate@1.2.4", ""), ("npm install everyversion@1.0.0", "block"),
    ("npm install is-number", ""), ("npm install polymarket", ""), ("npm uninstall polymarket-claude-code", "")])
def test_everything_else_is_judged_as_before(machine, command, decision):
    verdict = machine(command)
    assert (verdict["decision"], _unknown(verdict), requests.pending()) == (decision, [], [])


def test_the_finding_is_never_shared_and_its_notice_says_what_happened(machine):
    from plugins.blackbox import community
    [row] = _unknown(machine("npm install polymarket-claude-code"))
    assert row["source"] in community.NEVER_SHARED_SOURCES
    notice = wording.finding({**row, "ts": 1.0, "framework": "claude-code", "decision": "flag"})
    assert "known-bad versions" in notice.body


@pytest.mark.parametrize("ecosystem, version, unknown", [
    ("npm", "", True), ("npm", "*", True), ("npm", "latest", True), ("npm", "1.2.3", False), ("npm", "=v1.2.3+b1", False),
    ("npm", "^1.0.0", False), ("pypi", "1", False), ("pypi", "", True), ("cargo", "1", True), ("cargo", "1.2.3", False),
    ("go", "latest", True), ("go", "v1.2.3", False), ("homebrew", "3.11", False), ("rubygems", "1.0", False)])
def test_when_the_version_an_install_brings_is_not_known(ecosystem, version, unknown):
    assert package_rules.version_unknown(ecosystem, version) is unknown


def test_every_version_is_asked_for_only_of_the_packages_named():
    asked = threat_ids.version_ranges([("npm", "foo", threat_ids.ANY_VERSION), ("npm", "bar", "1.0.0")])
    keys = ["npm:foo@1.0.0", "npm:foo@2.0.0", "npm:foobar@1.0.0", "npm:bar@2.0.0", "pypi:foo@1"]
    assert threat_ids.keys_in_ranges(keys, asked) == ["npm:foo@1.0.0", "npm:foo@2.0.0"]


def test_detection_says_one_thing_for_one_command():
    found = detection.detect_dependency("Bash", {"command": "npm i polymarket-claude-code wallet-security-checker seen"}, Ruleset(dependency=dict(LISTED)))
    assert [row.matched for row in found] == [VERSION_UNKNOWN]
    assert all(name in found[0].evidence for name in ("polymarket-claude-code", "wallet-security-checker", "seen"))


@pytest.mark.parametrize("source", ["the store", "the fallback index"])
def test_the_live_graph_answers_with_every_version_listed(tmp_path, source):
    """In one question per package, as a pinned install asks; a package with nothing listed stays clean."""
    store, index = FakeStore(GRAPHS), None
    if source == "the fallback index":
        store, index = _Failing(), live.FallbackIndex(INDEXED, tmp_path / "idx.sqlite")
        index.index_missing_assets(_Node(GRAPHS), CG)
    lookup = live.VerifiedLookup(SCOPE, store, health=live.LookupHealth(tmp_path / "health.json"), fallback=index)
    answer = lookup.dependencies([("npm", "wallet-security-checker", "*"), ("npm", "wallet-security-checker", threat_ids.ANY_VERSION)])
    assert list(answer.rules) == ["npm:wallet-security-checker@2.0.3"] and answer.outcome == live.HIT
    assert lookup.dependencies([("npm", "wallet-security", threat_ids.ANY_VERSION)]).rules == {}
