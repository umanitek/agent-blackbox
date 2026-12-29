"""``ruleset.lookup_value`` on a bare name: what it checks, says it checked, and never claims more.

Linux round on 1.10.0 (BB-PENDING-702925): `blackbox lookup noblox.js-proxy` read the name as a domain only and
answered "not listed", while the hook blocked it as a verified npm package. Decided (the PM, 2026-12-24): a bare name
that looks like a package and is not a plausible domain (its last label is no public suffix) is looked up as a package
in every ecosystem the graph holds, any version; one that could be either is looked up as both; the answer names
what was checked and what matched, and an answer that was not an exact ``ecosystem:name@version`` check carries the
hint to give one. Contracts, on a compiled ruleset:
- "noblox.js-proxy" (``js-proxy`` is no public suffix) is checked as a package in every ecosystem, never as a domain;
  a whole-package listing or a listing of one version matches, naming the ecosystem;
- "socket.io" (``io`` is a public suffix) is checked as both, and a domain listing matches;
- a name listed in no ecosystem is "not listed" naming every ecosystem it was checked in;
- ``ecosystem:name`` checks that ecosystem, any version; ``ecosystem:name@version`` stays the exact check, no hint;
- a value that is only an indicator (an address) is checked as before.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import ruleset
from plugins.blackbox.kernel import threat_ids
from plugins.blackbox.ruleset import Ruleset


@pytest.fixture
def rules(monkeypatch):
    compiled = Ruleset()
    monkeypatch.setattr(ruleset, "get", lambda config=None: compiled)
    return compiled


def _listed(rules, ecosystem, name, version, title="malicious"):
    key = threat_ids.dependency_key(ecosystem, name, version)
    rules.dependency[key] = {"identifier": f"dep:{key}", "severity": "critical", "source": "public", "title": title}
    return key


PACKAGE_CHECKS = tuple(f"{ecosystem} package" for ecosystem in threat_ids.PACKAGE_ECOSYSTEMS)


def test_a_bare_name_that_is_no_plausible_domain_is_checked_as_a_package_in_every_ecosystem(rules):
    key = _listed(rules, "npm", "noblox.js-proxy", "*")
    answer = ruleset.lookup_value("noblox.js-proxy")
    assert answer.found and answer.identifier == key and answer.matches == (key,)
    assert answer.checked == PACKAGE_CHECKS, "checked as a domain, or not in every ecosystem"
    assert answer.hint, "a bare name is no exact check: the hint is given"


def test_a_listing_of_one_version_matches_a_bare_name(rules):
    key = _listed(rules, "pypi", "requests-proxy", "2.0.1")
    answer = ruleset.lookup_value("requests-proxy")
    assert answer.found and answer.matches == (key,) and "pypi package" in answer.checked


def test_a_name_that_could_be_either_is_checked_as_both(rules):
    domain = threat_ids.ioc_identifier("domain", "socket.io")
    rules.ioc[domain] = {"identifier": domain, "severity": "high", "source": "public", "name": "C2"}
    answer = ruleset.lookup_value("socket.io")
    assert answer.found and answer.matches == (domain,)
    assert answer.checked == PACKAGE_CHECKS + ("domain",) and answer.hint


def test_a_name_listed_nowhere_says_where_it_was_checked(rules):
    answer = ruleset.lookup_value("left-pad-proxy")
    assert not answer.found and answer.outcome == ruleset.live.CLEAN
    assert answer.checked == PACKAGE_CHECKS and answer.hint


def test_an_ecosystem_without_a_version_checks_that_ecosystem_any_version(rules):
    key = _listed(rules, "npm", "event-stream", "3.3.6")
    answer = ruleset.lookup_value("npm:event-stream")
    assert answer.found and answer.matches == (key,) and answer.checked == ("npm package",) and answer.hint


def test_an_exact_package_is_the_exact_check_with_no_hint(rules):
    key = _listed(rules, "npm", "event-stream", "3.3.6")
    answer = ruleset.lookup_value("npm:event-stream@3.3.6")
    assert answer.found and answer.matches == (key,) and answer.checked == ("npm package",) and not answer.hint
    assert not ruleset.lookup_value("npm:event-stream@3.3.5").found


def test_an_address_is_checked_as_an_indicator_as_before(rules):
    answer = ruleset.lookup_value("203.0.113.7")
    assert not answer.found and "ip" in " ".join(answer.checked) and all("package" not in kind for kind in answer.checked)
