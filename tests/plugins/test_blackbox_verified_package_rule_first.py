"""Of the rules that cover a package, the one that protects most judges the install.

Contract: a rule that only flags (a community one, a verified vulnerability or flag-only one, a lesser severity)
never stands in front of a verified rule that blocks, whichever of the two names the exact version and whichever the
whole package. The same for an install command and for a lockfile, and a rule that lists the versions it affects
judges those only, in both.

The verified records are in a real SPARQL store (rdflib) and read by the live lookup's own query (LES-182); the
community ones are put beside them by the real materialiser; the answer is the hook's own verdict in Block mode.
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("rdflib", reason="rdflib answers the real store query; CI installs it (blackbox-ci.yml)")

from _blackbox_loader import load_blackbox
from test_blackbox_live_lookup import CG, PART_A, _dep
from test_blackbox_live_lookup_store_tamper import STORE_URL, _RealStore
from test_blackbox_lookup_every_version import _listing

checks = load_blackbox("detection.manifests.checks")
community_tier = load_blackbox("ruleset.community_tier")
config = load_blackbox("kernel.config")
guard = load_blackbox("guard")
health = load_blackbox("ruleset.live.health")
hooks = load_blackbox("guard.hooks")
live_lookup = load_blackbox("ruleset.live.lookup")
registry = load_blackbox("detection.manifests.registry")
ruleset = load_blackbox("ruleset")
verdicts = load_blackbox("detection.manifests.verdicts")
live = ruleset.live

EXACT, WHOLE = "dep:npm:bad-pkg@1.0.0", "dep:npm:bad-pkg@*"


@pytest.fixture
def judge(tmp_path, monkeypatch):
    """``judge(verified triples, community identifiers)`` → ``ask(version, lockfile=False)``: the hook's verdict on
    installing that version by name, or from a lockfile that pins it."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setattr(live_lookup, "HEALTH", health.LookupHealth(tmp_path / "lookup-state.json"))
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    caches = (registry.PARSED, verdicts.VERDICTS, checks.SNAPSHOTS)

    def use(verified: list[tuple], community: tuple[str, ...] = ()):
        scope = live.VerifiedScope(context_graph_id=CG, store_url=STORE_URL, assertion_graphs=frozenset({PART_A}),
                                   suppressed_subjects=frozenset(), revoked_identifiers=frozenset(), package_aliases={}, built_at=1.0)
        store = _RealStore({PART_A: verified})
        rules = ruleset.Ruleset(context_graph_id=CG)
        rules.verified_scope = scope
        rules.community = {identifier: {"identifier": identifier, "source": "community", "enforcement": "flag", "severity": "critical",
                                        "kind": "malware", "name": "a community report"} for identifier in community}
        community_tier.materialize_community_rules(rules)
        assert len(rules.dependency) == len(community)
        monkeypatch.setattr(ruleset.Ruleset, "live_lookup", lambda self: live.VerifiedLookup(scope, store))
        monkeypatch.setattr(ruleset, "get", lambda cfg=None: rules)

        def ask(version: str, *, lockfile: bool = False) -> dict:
            for cache in caches:
                cache.clear()
            if not lockfile:
                return guard.tool_call_verdict("terminal", {"command": f"npm install 'bad-pkg@{version}'"})
            project = tmp_path / "project"
            project.mkdir(exist_ok=True)
            (project / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
                "": {"dependencies": {"bad-pkg": version}}, "node_modules/bad-pkg": {"version": version}}}), encoding="utf-8")
            return guard.tool_call_verdict("terminal", {"command": "npm ci", "workdir": str(project)})
        return ask
    yield use
    for cache in caches:
        cache.clear()


def _verified(version: str, *, kind: str = "malware", severity: str = "critical") -> list[tuple]:
    return _dep(f"urn:t:{version}-{kind}", "bad-pkg", version, kind=kind, severity=severity)


#: name → (verified records, community reports, the rule that blocks 1.0.0; None: nothing blocks it)
PAIRS = {
    "verified whole, community exact": (_verified("*"), (EXACT,), WHOLE),
    "verified exact, community whole": (_verified("1.0.0"), (WHOLE,), EXACT),
    "verified and community, both exact": (_verified("1.0.0"), (EXACT,), EXACT),
    "verified and community, both whole": (_verified("*"), (WHOLE,), WHOLE),
    "verified both, community both": (_verified("*") + _verified("1.0.0"), (EXACT, WHOLE), EXACT),
    "verified malware whole, verified vulnerability exact": (_verified("*") + _verified("1.0.0", kind="vulnerability"), (), WHOLE),
    "verified malware exact, verified vulnerability whole": (_verified("1.0.0") + _verified("*", kind="vulnerability"), (), EXACT),
    "verified critical whole, verified low exact": (_verified("*") + _verified("1.0.0", severity="low"), (), WHOLE),
    "community alone, both": ([], (EXACT, WHOLE), None),
    "verified vulnerability, community malware": (_verified("1.0.0", kind="vulnerability"), (WHOLE,), None),
}


@pytest.mark.parametrize("lockfile", [False, True], ids=["install", "lockfile"])
@pytest.mark.parametrize("pair", PAIRS)
def test_a_rule_that_only_flags_never_hides_one_that_blocks(judge, pair, lockfile):
    verified, community, blocks = PAIRS[pair]
    verdict = judge(verified, community)("1.0.0", lockfile=lockfile)
    assert verdict["findings"], "the package is listed: it is flagged whatever the tier"
    assert (verdict["decision"] == "block", verdict["blocked"]) == ((True, [blocks]) if blocks else (False, [])), verdict


def test_a_range_is_refused_by_the_verified_version_it_could_install(judge):
    ask = judge(_verified("1.0.0"), (WHOLE,))
    assert ask("^1.0.0")["blocked"] == [EXACT]
    assert ask("^2.0.0")["blocked"] == [] and ask("^2.0.0")["findings"]   # the community rule still flags it


@pytest.mark.parametrize("version, lockfile, blocked", [
    ("1.0.3", False, True), ("1.0.3", True, True), ("2.0.0", False, False), ("2.0.0", True, False),
    ("^1.0.0", False, True), ("^2.0.0", False, False)])
def test_a_rule_that_lists_its_versions_judges_those_only(judge, version, lockfile, blocked):
    listing = [*_listing("urn:t:listing", "bad-pkg", ["1.0.3", "1.0.4"]),
               ("urn:t:listing", "urn:blackbox:p:provenanceJson", json.dumps(json.dumps({"severity": "critical"})))]
    assert judge(listing)(version, lockfile=lockfile)["blocked"] == ([WHOLE] if blocked else [])
