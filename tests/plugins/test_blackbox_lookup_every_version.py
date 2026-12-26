"""A package asked about WITH a version is checked against every rule that covers that version (BB-290).

Live on two Macs: `blackbox lookup npm:noblox.js-proxy` said LISTED, and `npm:noblox.js-proxy@1.0.0` "not listed", for a
package whose every version is listed. The hook refused the install, so only the answer to a person, a script or an app
was wrong: an all-clear for malware. The lookup asked for the exact version's rule only.

Contracts, on records in a real SPARQL store (rdflib) read by the lookup's own query (LES-182), through the real v1
route, and the same in each client a person or an app uses (the command, the Python SDK, the TypeScript SDK):
- a version is covered by its own rule, in every spelling of the release, by the whole-package rule, and by a record
  that lists the versions it affects when that version is among them;
- an npm range is covered by every listed version it could install; a tag, or a range not read here, is checked as any
  version, and says so with the hint;
- another version of a package listed for some versions only is not listed;
- `name@version` with no ecosystem is checked in every ecosystem, and a PyPI name without its `[extras]`;
- a value nothing was checked for (an email address, `user@host`, a form not read here) is "could not tell", with the
  reason, from the route, both clients and the command (exit 3): never "not listed";
- the lookup never says "not listed" where the hook finds the install, and a verified rule is named before a community one.
Red on 098f2ddaea.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

pytest.importorskip("rdflib", reason="rdflib answers the real store query; CI installs it (blackbox-ci.yml)")

from _blackbox_loader import load_blackbox
from _v1_app import REPO, as_plain_program, build_v1
from test_blackbox_live_lookup import BP, CG, PART_A, TYPE, _dep
from test_blackbox_live_lookup_store_tamper import STORE_URL, _RealStore

from _blackbox_every_call import ODD
from blackbox.errors import InvalidRequest
from blackbox.testing import FakeEngine
from blackbox.testing.serving import Refused

bundled_sdk = load_blackbox("kernel.bundled_sdk")
command = load_blackbox("chat.lookup_command")
detection = load_blackbox("detection")
health = load_blackbox("ruleset.live.health")
live_lookup = load_blackbox("ruleset.live.lookup")
reading = load_blackbox("ruleset.value_lookup.reading")
ruleset = load_blackbox("ruleset")
live = ruleset.live

TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")


def _listing(subject: str, name: str, versions: list[str]) -> list[tuple]:
    """A bb package record that lists the versions it affects."""
    return [(subject, TYPE, "urn:blackbox:SourceObservation"), (subject, f"{BP}canonicalType", '"package"'),
            (subject, f"{BP}normalizedValue", f'"npm:{name}"'), (subject, f"{BP}ecosystem", '"npm"'),
            (subject, f"{BP}packageName", f'"{name}"'), (subject, f"{BP}kind", '"malware"'),
            (subject, f"{BP}lifecycleStatus", '"active"'),
            (subject, f"{BP}affectedJson", json.dumps(json.dumps([{"versions": versions}])))]


GRAPHS = {PART_A: _dep("urn:t:1", "noblox.js-proxy", "*") + _dep("urn:t:2", "event-stream", "3.3.6")
          + _dep("urn:t:3", "foo-bar", "1.0", eco="pypi") + _dep("urn:t:5", "example.org/bad", "v1.2.0", eco="go")
          + _dep("urn:t:6", "@scope/x", "*") + _listing("urn:t:4", "bb-versioned", ["1.0.3", "1.0.4"])}
COPIED = ("npm:event-stream@3.3.6.", "npm:event-stream@3.3.6-", "npm:event-stream@3.3.6_", "npm:event-stream@3.3.6~",
          "npm:event-stream@3.3.6!", "npm:event-stream@3.3..6", "npm:event-stream@3.3.6,")
#: What is asked → the rule that covers it (None: not listed).
CASES = {
    "npm:noblox.js-proxy": "npm:noblox.js-proxy@*",
    "npm:noblox.js-proxy@1.0.0": "npm:noblox.js-proxy@*",
    "NPM:Noblox.js-Proxy@1.0.0": "npm:noblox.js-proxy@*",
    "npm:noblox.js-proxy@^1.0.0": "npm:noblox.js-proxy@*",
    "npm:noblox.js-proxy@latest": "npm:noblox.js-proxy@*",
    "npm:event-stream@3.3.6": "npm:event-stream@3.3.6",
    "npm:event-stream@v3.3.6": "npm:event-stream@3.3.6",
    "npm:event-stream@=3.3.6": "npm:event-stream@3.3.6",
    "npm:event-stream@3.3.6+b1": "npm:event-stream@3.3.6",
    "npm:event-stream@=v3.3.6+fix.x86": "npm:event-stream@3.3.6",
    "npm:event-stream@3.3.5+b1": None,
    "npm:bb-versioned@1.0.4+b1": "npm:bb-versioned@*",
    "npm:bb-versioned@2.0.0+b1": None,
    "go:example.org/bad@1.2.0": "go:example.org/bad@v1.2.0",
    "npm:event-stream@3.3.5": None,
    "npm:event-stream@~3.3.0": "npm:event-stream@3.3.6",
    "npm:event-stream@>=3.0.0 <4.0.0": "npm:event-stream@3.3.6",
    "npm:event-stream@^4.0.0": None,
    "npm:event-stream@latest": "npm:event-stream@3.3.6",
    "npm:event-stream@*": "npm:event-stream@3.3.6",
    "npm:bb-versioned@1.0.4": "npm:bb-versioned@*",
    "npm:bb-versioned@2.0.0": None,
    "npm:bb-versioned@^1.0.0": "npm:bb-versioned@*",
    "npm:bb-versioned@^2.0.0": None,
    "pypi:foo-bar@1.0.0": "pypi:foo-bar@1.0",
    "pypi:Foo_Bar@2.0": None,
    "pypi:foo-bar@>=0.9": "pypi:foo-bar@1.0",
    "npm:left-pad@1.3.0": None,
    "npm:@scope/x@1.0.0": "npm:@scope/x@*",
    "pypi:foo-bar[extra]@1.0": "pypi:foo-bar@1.0",
    "pypi:foo-bar[a,b]@2.0": None,
    "pypi:foo-bar[extra]": "pypi:foo-bar@1.0",
    "foo-bar[extra]@1.0": "pypi:foo-bar@1.0",
    "foo-bar@1.0": "pypi:foo-bar@1.0",
    "noblox.js-proxy@1.0.0": "npm:noblox.js-proxy@*",
    "event-stream@3.3.6": "npm:event-stream@3.3.6",
    "event-stream@v3.3.6+b1": "npm:event-stream@3.3.6",
    "event-stream@^3.3.0": "npm:event-stream@3.3.6",
    "event-stream@3.3.5": None,
    "@scope/x@1.0.0": "npm:@scope/x@*",
    # copied with what followed it in the text: checked as any version
    **dict.fromkeys(COPIED, "npm:event-stream@3.3.6"),
}
#: Checked, but not as one exact ecosystem:name@version: the answer asks for it.
HINTED = {"npm:noblox.js-proxy", "npm:noblox.js-proxy@latest", "npm:event-stream@latest", "npm:event-stream@*", "pypi:foo-bar@>=0.9",
          "pypi:foo-bar[extra]", *COPIED, *(value for value in CASES if not value.lower().startswith(("npm:", "pypi:", "go:")))}
#: Nothing is checked for these: could not tell.
UNREAD = ("bob@mail.example", "john.doe@163.com", "admin@1password.com", "root@10.0.0.1", "deploy@build-host", "event-stream@latest",
          "not a value of any kind", "pypi:foo-bar==1.0", "npm:bar@npm:event-stream@3.3.6", "npm:bar@github:someone/event-stream",
          "npm:event-stream@3.3.6;", "npm:event-stream@3.3.6\u200b", "npm:event\u200b-stream@3.3.6", "event-stream@3.3.6\u200b",
          "npm:event-stream@\uff13.3.6", "npm:event-\u017ftream@3.3.6", "pypi:foo-bar[extra\u200b]@1.0",
          "event-stream@3.3.6.", "event-stream.@3.3.6", "npm:event-stream.@3.3.6", "npm:event-stream/@3.3.6", "npm:noblox.js-proxy.",
          "noblox.js-proxy.", "1.2.3.4.", "npm:scope/x@1.0.0", "npm:@scope", "pypi:foo-bar-@1.0", "go:example.org/bad/@v1.2.0")


@pytest.fixture
def rules(tmp_path, monkeypatch):
    """A verified graph in a real SPARQL store, read by the live lookup alone (nothing compiled)."""
    monkeypatch.setattr(live_lookup, "HEALTH", health.LookupHealth(tmp_path / "lookup-state.json"))
    scope = live.VerifiedScope(context_graph_id=CG, store_url=STORE_URL, assertion_graphs=frozenset({PART_A}),
                               suppressed_subjects=frozenset(), revoked_identifiers=frozenset(), package_aliases={}, built_at=1.0)
    compiled = ruleset.Ruleset(context_graph_id=CG)
    compiled.verified_scope = scope
    monkeypatch.setattr(ruleset.Ruleset, "live_lookup", lambda self: live.VerifiedLookup(scope, _RealStore(GRAPHS)))
    monkeypatch.setattr(ruleset, "get", lambda config=None: compiled)
    return compiled


@pytest.fixture
def answers(rules, tmp_path, monkeypatch):
    """The real v1 route's answer to each case, as sent."""
    v1 = build_v1(tmp_path, monkeypatch)
    as_plain_program(v1)
    replies = {value: v1.client.get("/api/v1/threats/lookup", params={"value": value},
                                    headers={"X-Blackbox-Token": v1.bearer}) for value in (*CASES, *UNREAD)}
    assert {value: reply.status_code for value, reply in replies.items()} == {**dict.fromkeys(CASES, 200), **dict.fromkeys(UNREAD, 400)}
    return {value: reply.json() for value, reply in replies.items()}


@pytest.fixture
def engine(answers):
    """An engine that gives those answers to a real client."""
    with FakeEngine() as fake:
        served = fake._serve

        def serve(route, ident, query, body):
            if route.operation != "threats.lookup":
                return served(route, ident, query, body)
            answer = answers[query["value"]]
            if error := answer.get("error"):
                raise Refused(400, error["code"], error["message"])
            return answer
        fake._serve = serve
        yield fake


@pytest.mark.parametrize("value", CASES)
def test_a_version_is_checked_against_every_rule_that_covers_it(rules, value):
    answer, rule = ruleset.lookup_value(value), CASES[value]
    assert (answer.found, answer.outcome) == ((True, live.HIT) if rule else (False, live.CLEAN)), answer
    assert answer.matches == ((rule,) if rule else ()) and bool(answer.hint) is (value in HINTED), answer


@pytest.mark.parametrize("value", UNREAD)
def test_a_value_nothing_was_checked_for_is_could_not_tell_and_never_a_package(rules, value):
    answer = ruleset.lookup_value(value)
    assert (answer.found, answer.outcome, answer.checked) == (False, live.COULD_NOT_TELL, ()) and answer.reason


@pytest.mark.parametrize("value, package", [
    ("go:example.org/~user/bad@v1.2.0+incompatible", ("example.org/~user/bad", "v1.2.0+incompatible")),
    ("pypi:foo@1!2.0", ("foo", "1!2.0")), ("pypi:foo@1.0+local.1", ("foo", "1.0+local.1")), ("npm:@scope/x@1.0.0-rc.1", ("@scope/x", "1.0.0-rc.1")),
    ("maven:org.example:thing@1.0.Final", ("org.example:thing", "1.0.Final")), ("composer:some/thing@v2.0.0", ("some/thing", "v2.0.0")),
    ("homebrew:gtk+@3.24", ("gtk+", "3.24")), ("homebrew:gtk+@3", ("gtk+", "3")), ("npm:foo_@1.0.0", ("foo_", "1.0.0")),
    ("npm:@-x/y@1.0.0", ("@-x/y", "1.0.0")), ("npm:foo@1.0.0--x.y", ("foo", "1.0.0--x.y")), ("maven:org.a:b@1.0", ("org.a:b", "1.0")),
    ("cargo:foo_bar@1.0.0", ("foo_bar", "1.0.0")), ("rubygems:foo@1.0.0.pre", ("foo", "1.0.0.pre")),
    ("nuget:Some.Thing@1.0.0.0", ("Some.Thing", "1.0.0.0")), ("maven:org.example:thing@[1.0,2.0)", ("org.example:thing", ""))])
def test_the_signs_an_ecosystem_uses_are_still_read(value, package):
    [read] = reading.read(value).packages
    assert (read.name, read.version) == package


def test_an_indicator_copied_with_a_full_stop_is_still_found():
    """A domain may end in one; a URL may too, so it is asked for as given and without what a sentence puts after it."""
    domain = reading.read("evil.example.")
    assert domain.identifiers == ("ioc:domain:evil.example",) and {package.name for package in domain.packages} == {"evil.example"}
    assert set(reading.read("https://evil.example/a.").identifiers) >= {"ioc:url:https://evil.example/a", "ioc:url:https://evil.example/a."}
    assert "ioc:endpoint:203.0.113.7:80" in reading.read("203.0.113.7:80.").identifiers
    assert reading.read("https://evil.example/a").identifiers == ("ioc:url:https://evil.example/a",)


def test_a_graph_that_can_not_answer_is_the_engines_error_not_the_values(rules, tmp_path, monkeypatch):
    monkeypatch.setattr(ruleset.Ruleset, "dependency_rules", lambda self, candidates: live.LookupAnswer(
        {}, live.COULD_NOT_TELL, "the graph store did not answer in time"))
    v1 = build_v1(tmp_path, monkeypatch)
    as_plain_program(v1)
    codes = {}
    for value in ("npm:left-pad@1.3.0", "bob@mail.example"):
        reply = v1.client.get("/api/v1/threats/lookup", params={"value": value}, headers={"X-Blackbox-Token": v1.bearer})
        error = reply.json()["error"]
        codes[value] = (reply.status_code, error["code"], error.get("param") or "")
    assert codes == {"npm:left-pad@1.3.0": (503, "graph_unavailable", ""), "bob@mail.example": (400, "invalid_request", "value")}


def test_no_odd_value_is_the_engines_failure(rules, tmp_path, monkeypatch):
    """The values the real-engine SDK suite sends to every call: bad input never gives a 5xx."""
    v1 = build_v1(tmp_path, monkeypatch)
    as_plain_program(v1)
    monkeypatch.setattr(load_blackbox("dashboard.v1_routes.limits"), "lookup_wait", lambda agent: 0)
    codes = {repr(value)[:40]: v1.client.get("/api/v1/threats/lookup", params={"value": value},
                                            headers={"X-Blackbox-Token": v1.bearer}).status_code for value in ODD}
    assert set(codes.values()) <= {200, 400}, codes


def test_the_route_and_the_python_client_give_the_same_answers(answers, engine):
    bb = engine.connect()
    assert {value: answers[value]["found"] for value in CASES} == {value: bool(rule) for value, rule in CASES.items()}
    assert {value: bb.threats.lookup(value).found for value in CASES} == {value: bool(rule) for value, rule in CASES.items()}
    assert bb.threats.lookup("npm:noblox.js-proxy@1.0.0").tier == "verified"
    for value in UNREAD:
        with pytest.raises(InvalidRequest, match="could not tell: .+"):
            bb.threats.lookup(value)


def test_the_command_says_listed_and_exits_1(engine, monkeypatch, capsys):
    sdk = bundled_sdk.client()
    monkeypatch.setattr(bundled_sdk, "client", lambda: SimpleNamespace(connect=lambda: sdk.connect(home=engine.home), errors=sdk.errors))
    for value, rule in CASES.items():
        code, said = command.cmd_lookup(SimpleNamespace(value=value)), capsys.readouterr().out
        assert (code, "LISTED in the verified graph" in said, "not listed" in said) == ((1, True, False) if rule else (0, False, True)), said
    for value in UNREAD:
        code, said = command.cmd_lookup(SimpleNamespace(value=value)), capsys.readouterr().out
        assert (code, "could not tell — nothing was checked" in said, "not listed" in said) == (3, True, False), said


@pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
def test_the_typescript_client_gives_the_same_answers(engine, tmp_path):
    script = tmp_path / "lookup.mts"
    script.write_text(f"""
import {{ connect }} from "{(REPO / 'plugins/blackbox/sdk/typescript/src/index.ts').as_uri()}";
const bb = await connect({{ home: {json.dumps(str(engine.home))}, readRetries: 0 }});
const out = {{}};
for (const value of {json.dumps(list(CASES))}) out[value] = (await bb.threats.lookup(value)).found;
for (const value of {json.dumps(list(UNREAD))}) out[value] = await bb.threats.lookup(value).then((m) => m.found, (e) => e.name + ": " + e.message);
process.stdout.write(JSON.stringify(out));
""", encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    out = json.loads(done.stdout)
    assert {value: out[value] for value in CASES} == {value: bool(rule) for value, rule in CASES.items()}
    assert all("InvalidRequest: " in str(out[value]) and "could not tell" in str(out[value]) for value in UNREAD), out


def test_the_lookup_never_says_not_listed_where_the_hook_finds_the_install(rules):
    """The drift guard: the hook's own detector on the same rules (a tag, or a range the hook passes, the lookup may name)."""
    install = {"npm": ("npm install '{}@{}'", "@"), "pypi": ("pip install '{}=={}'", "==")}
    missed = []
    for value in CASES:
        ecosystem, _, rest = value.partition(":")
        name, _, version = rest.rpartition("@")
        if not name or ecosystem.lower() not in install or (ecosystem == "pypi" and not version[0].isdigit()):
            continue
        asked = {"command": install[ecosystem.lower()][0].format(name, version)}
        if detection.detect_dependency("terminal", asked, rules) and not ruleset.lookup_value(value).found:
            missed.append(value)
    assert missed == []


def test_a_verified_rule_is_named_before_a_community_one(rules):
    rules.dependency["npm:noblox.js-proxy@1.0.0"] = {"identifier": "dep:npm:noblox.js-proxy@1.0.0", "source": "community",
                                                     "severity": "low", "title": "a report"}
    answer = ruleset.lookup_value("npm:noblox.js-proxy@1.0.0")
    assert answer.identifier == "npm:noblox.js-proxy@*" and answer.rule["source"] == "public"
    assert set(answer.matches) == {"npm:noblox.js-proxy@*", "npm:noblox.js-proxy@1.0.0"}
