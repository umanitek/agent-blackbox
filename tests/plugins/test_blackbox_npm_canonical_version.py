"""An npm version is judged as the version npm installs, however it is written.

npm reads ``3.3.6+b1``, ``=v3.3.6`` and ``3.03.6`` as 3.3.6 (semver: build metadata does not name another release;
npm parses a spec loosely). Contract (LES-105): the hook, in Block mode, gives each spelling the verdict of the
version it installs, for an install command, a lockfile and a package.json; another version is not refused; and what
is asked of OSV, and may be reported, is the canonical version. The lookup, the command and both SDKs are held by the
same spellings in ``test_blackbox_lookup_every_version``.

The verified records are in a real SPARQL store, read by the live lookup's own query (LES-182).
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("rdflib", reason="rdflib answers the real store query; CI installs it (blackbox-ci.yml)")

from _blackbox_loader import load_blackbox
from test_blackbox_live_lookup import _dep
from test_blackbox_lookup_every_version import _listing
import test_blackbox_verified_package_rule_first as rule_first

detection = load_blackbox("detection")
guard = load_blackbox("guard")
ruleset = load_blackbox("ruleset")
threat_ids = load_blackbox("kernel.threat_ids")
verdict_on = rule_first.judge   # the fixture: the hook's own Block verdict on these records

EXACT = _dep("urn:t:1", "bad-pkg", "3.3.6")
LISTING = [*_listing("urn:t:2", "bad-pkg", ["3.3.6"]),
           ("urn:t:2", "urn:blackbox:p:provenanceJson", json.dumps(json.dumps({"severity": "critical"})))]
#: How npm reads each spelling, as its own parser (``semver.valid(spec, true)``, semver 7) answered; None: no version.
READ_AS = {"3.3.6": "3.3.6", "3.3.6+b1": "3.3.6", "v3.3.6+b1": "3.3.6", "3.3.6+fix.x86": "3.3.6", "==3.3.6": "3.3.6",
           "=v3.3.6": "3.3.6", "v=3.3.6": "3.3.6", "vv3.3.6": "3.3.6", "= 3.3.6": "3.3.6", "3.03.6": "3.3.6", "03.3.6": "3.3.6",
           "3.3.6-rc.1+b1": "3.3.6-rc.1", "3.3.6rc1": "3.3.6-rc1", "3.3.6-next.1+fix": "3.3.6-next.1",
           "3.3.67.1": "3.3.6-7.1", "3.3.6-01": "3.3.6-1", "3.3.6.0": None, "3.3": None, "latest": None}
LISTED = [spelling for spelling, version in READ_AS.items() if version == "3.3.6"]


@pytest.mark.parametrize("spelling", READ_AS)
def test_a_version_is_read_as_npm_reads_it(spelling):
    assert threat_ids.versions.canonical("npm", spelling) == (READ_AS[spelling] or spelling)
    assert threat_ids.versions.canonical("pypi", spelling) == spelling   # a PyPI local version is another build


@pytest.mark.parametrize("records", [EXACT, LISTING], ids=["exact-rule", "listed-versions"])
def test_every_spelling_of_a_listed_version_is_refused_and_another_version_is_not(verdict_on, records):
    ask = verdict_on(records)
    assert {spelling: ask(spelling)["decision"] for spelling in LISTED} == dict.fromkeys(LISTED, "block")
    assert {spelling: ask(spelling, lockfile=True)["decision"] for spelling in LISTED} == dict.fromkeys(LISTED, "block")
    for other in ("3.3.5+b1", "3.3.60", "3.3.6-rc.1+b1", "13.3.6+b1"):
        assert ask(other)["blocked"] == ask(other, lockfile=True)["blocked"] == [], other


@pytest.mark.parametrize("spec, blocked", [("3.3.6+b1", True), ("3.3.6+fix", True), ("=v3.3.6+fix", True), ("3.3.5+fix", False)])
def test_a_package_json_pin_is_read_the_same_way(verdict_on, tmp_path, spec, blocked):
    verdict_on(EXACT)
    project = tmp_path / "manifest-only"
    project.mkdir()
    (project / "package.json").write_text(json.dumps({"dependencies": {"bad-pkg": spec}}), encoding="utf-8")
    verdict = guard.tool_call_verdict("terminal", {"command": "npm install", "workdir": str(project)})
    assert (verdict["decision"] == "block") is blocked, verdict


def test_what_is_asked_of_osv_and_reported_names_the_canonical_version():
    asked = []
    found = detection.discover_dependency_candidates(
        "terminal", {"command": "npm install bad-pkg@3.3.6+b1 bad-pkg@3.3.6"}, ruleset.Ruleset(),
        lambda *package: asked.append(package) or {"advisory_id": "MAL-1", "severity": "critical", "kind": "malware"})
    assert asked == [("npm", "bad-pkg", "3.3.6")]
    assert [finding.identifier for finding in found] == ["dep:npm:bad-pkg@3.3.6"]
