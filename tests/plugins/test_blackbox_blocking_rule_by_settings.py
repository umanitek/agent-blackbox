"""Which rule refuses an install is decided under the person's own settings, and an unanswered check is never clean.

Contract:

- of all the rules that cover an install, any that blocks under the person's settings refuses it, whichever rule would
  otherwise be shown: a lesser malware rule never hides a graver vulnerability once vulnerable packages are on Block,
  and a rule the person switched off never hides another one;
- "could not check" holds the install unless a rule blocks it: a rule that only flags never lifts the hold;
- a lockfile the verified graph could not be asked about is said "not checked", and that answer is asked for again;
- the eleventh listed package of a lockfile is refused like the first ten.

The records are in a real SPARQL store read by the live lookup's own query (LES-182); the answers are the hook's verdicts.
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("rdflib", reason="rdflib answers the real store query; CI installs it (blackbox-ci.yml)")

import test_blackbox_verified_package_rule_first as rule_first
from _blackbox_loader import load_blackbox
from test_blackbox_live_lookup import _dep

config = load_blackbox("kernel.config")
constants = load_blackbox("kernel.constants")
hooks = load_blackbox("guard.hooks")
live = load_blackbox("ruleset").live
overrides = load_blackbox("overrides")
permissions = load_blackbox("shields.files.sandbox.permissions.model")
ruleset = load_blackbox("ruleset")
shields = load_blackbox("shields")

verdict_on = rule_first.judge
EXACT, WHOLE, _verified = rule_first.EXACT, rule_first.WHOLE, rule_first._verified
BOTH_FORMS = pytest.mark.parametrize("lockfile", [False, True], ids=["install", "lockfile"])
UNCHECKED = f"blackbox:{constants.UNCHECKED_PACKAGE}"


def _vulnerable_blocks(monkeypatch) -> None:
    monkeypatch.setattr(hooks.shields, "hook_permissions", lambda agent="", folder="": permissions.HookPermissions(
        modes=((constants.KIND_VULNERABILITY, "vulnerable-packages", permissions.Mode.BLOCK),)))


def _silent(monkeypatch, answers: list[bool], *, empty: bool = False) -> None:
    """The verified graph gives no answer while *answers* says so (one entry a question, the last one kept); what is
    known anyway (another tier, a part of the answer) still comes with it, unless *empty*."""
    ask = ruleset.Ruleset.dependency_rules

    def dependency_rules(self, candidates):
        answer = ask(self, candidates)
        silent = answers.pop(0) if len(answers) > 1 else answers[0]
        return live.LookupAnswer({} if empty else answer.rules, live.COULD_NOT_TELL, "the graph store did not answer in time") if silent else answer
    monkeypatch.setattr(ruleset.Ruleset, "dependency_rules", dependency_rules)


@BOTH_FORMS
@pytest.mark.parametrize("malware, vulnerability, blocked", [("1.0.0", "*", WHOLE), ("*", "1.0.0", EXACT)])
def test_a_lesser_malware_rule_never_hides_a_vulnerability_the_person_blocks(verdict_on, monkeypatch, malware, vulnerability,
                                                                            blocked, lockfile):
    ask = verdict_on(_verified(malware, severity="low") + _verified(vulnerability, kind="vulnerability"))
    assert ask("1.0.0", lockfile=lockfile)["blocked"] == []   # by default a vulnerability only flags
    _vulnerable_blocks(monkeypatch)
    verdict = ask("1.0.0", lockfile=lockfile)
    assert (verdict["decision"], verdict["blocked"]) == ("block", [blocked]), verdict
    assert len(verdict["findings"]) == 1   # one finding an install: the rule that refused it


@BOTH_FORMS
def test_a_rule_the_person_switched_off_never_hides_another(verdict_on, lockfile):
    ask = verdict_on(_verified("*") + _verified("1.0.0"))
    assert ask("1.0.0", lockfile=lockfile)["blocked"] == [EXACT]
    overrides.OverrideStore().unblock(EXACT, "a mistake")
    assert ask("1.0.0", lockfile=lockfile)["blocked"] == [WHOLE]
    overrides.OverrideStore().unblock(WHOLE, "a mistake")
    verdict = ask("1.0.0", lockfile=lockfile)
    assert (verdict["decision"], verdict["blocked"]) == ("flag (local override)", [])


@pytest.mark.parametrize("verified, community", [
    ([], (EXACT,)), ([], (WHOLE,)), (_verified("1.0.0", kind="vulnerability"), ()), (_verified("*", severity="low"), ())],
    ids=["community exact", "community whole", "vulnerability", "below the block severity"])
def test_a_rule_that_only_flags_never_lifts_the_could_not_check_hold(verdict_on, monkeypatch, verified, community):
    ask = verdict_on(verified, community)
    assert ask("1.0.0")["blocked"] == []
    _silent(monkeypatch, [True])
    verdict = ask("1.0.0")
    assert (verdict["decision"], verdict["blocked"]) == ("block", [UNCHECKED]), verdict
    assert len(verdict["findings"]) == 2   # the rule that flags is still shown


def test_a_rule_that_blocks_needs_no_hold(verdict_on, monkeypatch):
    ask = verdict_on(_verified("1.0.0"), (WHOLE,))
    _silent(monkeypatch, [True])
    assert ask("1.0.0")["blocked"] == [EXACT]


def test_a_lockfile_the_graph_did_not_answer_for_is_not_checked_and_asked_again(verdict_on, monkeypatch, tmp_path):
    ask = verdict_on(_verified("1.0.0"))
    _silent(monkeypatch, [True, False], empty=True)   # the first question gets no answer, the next one does
    first = ask("1.0.0", lockfile=True)
    assert any("not checked" in note and "did not answer in time" in note for note in first["notes"]), first["notes"]
    again = rule_first.guard.tool_call_verdict("terminal", {"command": "npm ci", "workdir": str(tmp_path / "project")})
    assert again["blocked"] == [EXACT] and not again["notes"], again


def test_one_unanswered_part_of_a_large_lockfile_is_said_and_nothing_is_kept(verdict_on, monkeypatch, tmp_path):
    ask = verdict_on(_verified("1.0.0", kind="vulnerability") + _dep("urn:t:evil", "evil-pkg", "1.0.0", kind="malware", severity="critical"))
    ask("1.0.0", lockfile=True)
    lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"bad-pkg": "1.0.0", "evil-pkg": "1.0.0"}},
                                               "node_modules/bad-pkg": {"version": "1.0.0"}, "node_modules/evil-pkg": {"version": "1.0.0"}}}
    (tmp_path / "project" / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr(rule_first.verdicts, "LOOKUP_CHUNK", 2)   # one package a question: its version, and the whole package
    _silent(monkeypatch, [False, True, False], empty=True)
    install = ("terminal", {"command": "npm ci", "workdir": str(tmp_path / "project")})
    first = rule_first.guard.tool_call_verdict(*install)
    assert [found["identifier"] for found in first["findings"]] == [EXACT]
    assert any("partly checked" in note and "did not answer in time" in note for note in first["notes"]), first["notes"]
    assert rule_first.guard.tool_call_verdict(*install)["blocked"] == ["dep:npm:evil-pkg@1.0.0"]


def test_the_eleventh_listed_package_is_refused_like_the_first(verdict_on, tmp_path):
    names = [f"weak-{number}" for number in range(12)]
    ask = verdict_on([triple for name in names for triple in _dep(f"urn:t:{name}", name, "*", kind="vulnerability", severity="critical")]
                     + _dep("urn:t:evil", "evil-pkg", "1.0.0", kind="malware", severity="critical"))
    ask("1.0.0", lockfile=True)
    (tmp_path / "project" / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {name: "1.0.0" for name in (*names, "evil-pkg")}},
        **{f"node_modules/{name}": {"version": "1.0.0"} for name in (*names, "evil-pkg")}}}), encoding="utf-8")
    verdict = rule_first.guard.tool_call_verdict("terminal", {"command": "npm ci", "workdir": str(tmp_path / "project")})
    assert verdict["blocked"] == ["dep:npm:evil-pkg@1.0.0"], verdict["blocked"]
    assert len(verdict["findings"]) == rule_first.verdicts.MAX_LISTED
