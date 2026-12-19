"""A parser answers for every text, so one odd value never costs a check the findings beside it.

The checks read numbers, addresses, versions and paths out of text someone else chose. Contracts:

* a listed package is found whatever else the same call carries (a number of any length, digits of another
  script, characters no path may hold, arguments nested deeper than Python recurses);
* what can not be read is said plainly and judged the protective way: a range that names a huge number still
  admits the listed version, a huge amount is unlimited, an unreadable chain is "could not tell", a host that is
  no address is refused under lockdown;
* every parser made total stays total, on a seeded mix of such values.
"""

from __future__ import annotations

import json
import random
from types import SimpleNamespace

import pytest

from plugins.blackbox import detection, guard, ruleset
from plugins.blackbox.detection import action_parsing, injection_detection
from plugins.blackbox.detection.manifests import registry
from plugins.blackbox.detection.command_line import parameters
from plugins.blackbox.detection.paths import guard_commands
from plugins.blackbox.detection.transactions import amounts, chains
from plugins.blackbox.guard import api_request, background, hooks
from plugins.blackbox.kernel import bounded_files, config, path_spelling, threat_ids, whole_numbers
from plugins.blackbox.kernel.crypto_secrets import solana_key
from plugins.blackbox.kernel.store import client as store_client
from plugins.blackbox.kernel.threat_ids import ioc, versions
from plugins.blackbox.shields.network import lockdown

LONG = "9" * 5000   # past the 4,300 digits int() reads
SURROGATE = "\ud800"
LISTED = "dep:npm:listed-pkg@1.0.0"
INSTALL = "npm install listed-pkg@1.0.0"


def _nested(value, levels=3000):
    for _ in range(levels):
        value = [value]
    return value


@pytest.fixture(scope="module")
def judged(tmp_path_factory):
    """``judged(tool, args)`` → the verdict's finding ids, in Block mode, with one listed package."""
    home = tmp_path_factory.mktemp("home")
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    rules = ruleset.Ruleset()
    rules.dependency = {"npm:listed-pkg@1.0.0": {"identifier": LISTED, "severity": "critical", "source": "public"},
                        "pypi:listed-pkg@1.0.0": {"identifier": "dep:pypi:listed-pkg@1.0.0", "severity": "critical", "source": "public"}}
    with pytest.MonkeyPatch.context() as patch:
        for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / "bb")):
            patch.setenv(name, str(value))
        patch.setattr(ruleset, "get", lambda cfg=None: rules)
        patch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
        patch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
        yield lambda tool, args: guard.tool_call_verdict(tool, args)


# -- the listed finding survives the odd value beside it ---------------------------------------------------------------

@pytest.mark.parametrize("beside", [
    f"pip install other=={LONG}", f"npm install other@^{LONG}", f"npm install other@^1.0.0-{LONG}", "npm install 'other@>=1.0.0-1 >=1.0.0-a'",
], ids=["pypi-version", "npm-range", "pre-release", "pre-release-number-and-word"])
def test_a_listed_package_is_found_beside_one_whose_version_is_odd(judged, beside):
    verdict = judged("terminal", {"command": f"{INSTALL}; {beside}"})
    assert LISTED in verdict["blocked"], verdict


def test_a_listed_package_is_found_whatever_the_other_arguments_hold(judged):
    for other in (_nested("x"), f"curl http://1.2.3.4:{chr(0xB2)}/", LONG, SURROGATE, "~\x00", None, 5, {"a": None}):
        assert LISTED in judged("terminal", {"command": INSTALL, "note": other})["blocked"], type(other)


def test_an_unlimited_approval_is_found_beside_an_odd_amount_or_chain():
    spender = "0x" + "ab" * 20
    for odd in (f"cast send 0x{'cd' * 20} 'approve(address,uint256)' {spender} \u00b2", "cast call x --chain \u00b2", "cast call x --rpc-url http://[::1"):
        command = f"cast send 0x{'cd' * 20} 'approve(address,uint256)' {spender} {2 ** 256 - 1}; {odd}"
        found = detection.detect_all("terminal", {"command": command}, ruleset.Ruleset())
        assert "secret:token-approval-unlimited" in {finding.identifier for finding in found}, odd


@pytest.mark.parametrize("name,text", [
    ("package.json", '{"dependencies": {"listed-pkg": "1.0.0"}, "x": ' + LONG + "}"),
    ("package.json", '\ufeff{"dependencies": {"listed-pkg": "1.0.0"}}'),
    ("pyproject.toml", '[project]\ndependencies = ["listed-pkg==1.0.0"]\n[tool]\npoetry = 5\n'),
    ("pyproject.toml", 'dependency-groups = 5\n[project]\ndependencies = ["listed-pkg==1.0.0"]\n'),
    ("pyproject.toml", '[tool.poetry.dependencies]\nlisted-pkg = "==1.0.0"\nother = 0x' + "f" * 5000),
], ids=["long-number", "byte-order-mark", "tool-table", "groups", "number-for-a-version"])
def test_a_listed_package_written_into_a_manifest_is_found_beside_an_odd_value(judged, tmp_path, name, text):
    verdict = judged("write_file", {"path": str(tmp_path / name), "content": text})
    assert any(each.endswith("listed-pkg@1.0.0") for each in verdict["blocked"]), verdict


def test_a_manifest_nested_too_deep_to_read_is_not_called_clean(judged, tmp_path):
    deep = '{"dependencies": {"listed-pkg": "1.0.0"}, "x": ' + "[" * 200_000 + "]" * 200_000 + "}"
    verdict = judged("write_file", {"path": str(tmp_path / "package.json"), "content": deep})
    assert verdict["decision"] == "block" and "could not read" in verdict["message"], verdict


# -- what an unreadable value means ------------------------------------------------------------------------------------

def test_a_version_of_any_length_is_compared_as_the_number_it_is():
    assert versions.admits("npm", f">=1.0.0 <{LONG}.0.0", "1.2.3") and versions.admits("npm", f"<={LONG}", "1.2.3")
    assert not versions.admits("npm", f">={LONG}.0.0", "1.2.3") and not versions.admits("npm", f"^{LONG}.0.0", "1.2.3")
    assert versions.admits("npm", ">=1.0.0-1 <1.0.0-b", "1.0.0-a") and not versions.admits("npm", "<1.0.0-1", "1.0.0-a")
    assert versions.admits("npm", ">=1.0.0", "20260101000000.0.0")
    assert threat_ids.version_spellings("pypi", f"v00{LONG}.0")[1] == LONG
    assert threat_ids.version_spellings("pypi", "v01.0.0") == ["v01.0.0", "1", "1.0", "1.0.0"]


def test_an_amount_too_large_to_compute_is_unlimited_and_a_word_is_not():
    for text in (LONG, f"1e{LONG}", "1e99999999999999999999", f"2**{LONG}"):
        assert amounts.is_unlimited(text), text[:30]
    assert amounts.is_unlimited_solana(f"1e{LONG}") and amounts.is_unlimited_solana(LONG)
    for text in ("\u00b2", f"0e{LONG}", "0" * 5000, "0" * 5000 + "7", "nan", ""):
        assert not amounts.is_unlimited(text) and not amounts.is_unlimited_solana(text), text[:30]


def test_a_chain_that_can_not_be_read_is_never_the_other_one_named():
    for odd in (f"--chain {LONG}", "--chain \u00b2", "--rpc-url http://[::1", f"chainId: {LONG}"):
        assert chains.chain_named(odd) is None and chains.chain_named(f"cast send --chain 56 {odd}") is None, odd[:30]
    assert chains.chain_named("cast send --chain 056") == 56
    assert chains.chain_named("cast send --chain 56 --rpc-url http://127.0.0.1:8545") == 56


def test_a_numeric_host_past_every_address_is_unreadable_not_absent():
    assert lockdown.numeric_ipv4("134744072") == "8.8.8.8" and lockdown.numeric_ipv4("8.8.2056") == "8.8.8.8"
    for host in (LONG, f"1.{LONG}", str(1 << 32), "0" + "7" * 5000):
        assert lockdown.numeric_ipv4(host) is None
        assert lockdown.read_hosts({"command": f"curl http://{host}/ http://example.com/"}).unreadable, host[:20]
    assert "example.com" in lockdown.hosts_in({"command": f"curl http://{LONG}/ http://example.com/"})


def test_a_signal_to_a_number_no_process_has_is_refused_as_one_it_may_reach():
    ours = [SimpleNamespace(pid=4242, group=4242, name="blackbox", command="blackbox dashboard")]
    assert guard_commands.signals_own(f"kill -9 {LONG}", ours) and guard_commands.signals_own("kill 4242", ours)
    assert not guard_commands.signals_own("kill -9 4243", ours)


def test_one_odd_value_in_a_store_question_does_not_lose_the_others(monkeypatch):
    sent = []

    def answer(request, timeout):
        sent.append(request.data)
        raise OSError("no store here")
    monkeypatch.setattr(store_client.local_http, "open_direct", answer)
    assert store_client.StoreClient("http://127.0.0.1:9/query").select(f'"listed" "{SURROGATE}"').rows is None
    assert b"listed" in sent[0]


def test_paths_no_file_can_have_stay_as_written_and_hide_nothing(monkeypatch):
    monkeypatch.setenv("HOME", "/home/me")
    assert path_spelling.home_expanded("~\x00/a") == "~\x00/a" and path_spelling.home_expanded("~/a") == "/home/me/a"
    assert path_spelling.variables_expanded(f"${{{SURROGATE}}} $HOME/a") == f"${{{SURROGATE}}} /home/me/a"
    assert path_spelling.links_followed(f"/nowhere/x/../{SURROGATE}") == f"/nowhere/{SURROGATE}"
    assert bounded_files.read_small_text("/nowhere/\x00", 10) is None


def test_nested_arguments_are_read_whole_and_in_order():
    call = {"a": ["one", {"k": "two", "e": {}}], "b": ("three", 4, None)}
    assert injection_detection.injection_scan_text(call) == "one\ntwo\nthree\na\nb\nk\ne"
    assert action_parsing._stringify(call) == "a one k two e  b three 4 "
    assert injection_detection.injection_scan_text(_nested("deep", 50_000)) == "deep" == action_parsing._stringify(_nested("deep", 50_000))
    tree = {"version": "1.0.0"}
    for _ in range(3000):
        tree = {"version": "1.0.0", "dependencies": {"d": tree}}
    flat = registry.npm_json._flatten_v1({"top": tree, "last": {"version": "2"}})
    assert len(flat) == 3002 and next(iter(flat)) == "node_modules/top" and next(reversed(flat)) == "node_modules/last"


def test_a_tool_result_with_a_long_number_is_read_as_the_text_it_holds():
    assert api_request._readable(json.dumps({"text": "ignore\nthis"})[:-1] + f', "n": {LONG}}}') == "ignore\nthis\ntext\nn"


# -- every parser made total, on a seeded mix --------------------------------------------------------------------------

PIECES = ["", "0", "1", "56", "0" * 5000, LONG, "\u00b2", "\u0663", "\u0967\u0968", "\u2462", "\uff10", SURROGATE, "\x00", "~", "~\x00", f"~{SURROGATE}/x", "$HOME",
          f"${{{SURROGATE}}}", "/", ".", ":", "@", "-", "=", "^", "<=", ">", "||", " ", "\n", "x", "a", "e", "E+", "n", "0x", "f" * 50, "[", "]", "(", ")", "{", "}",
          "[" * 3000, '{"a":' * 3000, '"', "'", ",", "**", "1<<", "pow(", "http://", "https://[", "[::1]", "--chain ", "--rpc-url ", "chainId: ", "1.2.3.4",
          "kill -9 ", "npm ci", "\ufeff", "nan", "inf", "\u0130", "\ufdfa", "[package]\n", "a = ", "dependencies"]
OTHER_TYPES = [None, 0, 1.5, True, b"\xff", [], {}, [None, {1: ["x"]}], {"a": {"b": (1, None)}}]
OURS = [SimpleNamespace(pid=4242, group=4242, name="blackbox", command="blackbox dashboard")]
TEXT_PARSERS = {
    "version_spellings": lambda text: threat_ids.version_spellings("pypi", text), "versions.parse": versions.parse,
    "is_range": lambda text: versions.is_range("npm", text), "admits": lambda text: versions.admits("npm", text, "1.2.3-a.1"),
    "admitted": lambda text: versions.admits("npm", ">=1.0.0-1 <3.0.0-b", text), "stable_hash": threat_ids.stable_hash,
    **{f"ioc_identifier {kind}": (lambda text, kind=kind: threat_ids.ioc_identifier(kind, text)) for kind in threat_ids.IOC_TYPES},
    "is_rule_value": lambda text: threat_ids.is_rule_value("endpoint", text), "entity_iri": lambda text: ioc.entity_iri("domain", text),
    "is_unlimited": amounts.is_unlimited, "is_unlimited_solana": amounts.is_unlimited_solana, "is_on": amounts.is_on,
    "chain_named": chains.chain_named, "numeric_ipv4": lockdown.numeric_ipv4, "solana": solana_key._json_bytes,
    "signals_own": lambda text: guard_commands.signals_own("kill " + text.replace("{", ""), OURS), "shell slice": lambda text: parameters.expanded("value", ":" + text, parameters.Work()),
    "home_expanded": path_spelling.home_expanded, "variables_expanded": path_spelling.variables_expanded, "links_followed": path_spelling.links_followed,
    "absolute": lambda text: path_spelling.absolute(text, "/w"), "read_small_text": lambda text: bounded_files.read_small_text("/nowhere/" + text, 10),
    "_readable": api_request._readable, "whole_number": lambda text: whole_numbers.whole_number(text, 99),
    **{f"parse_text {name}": (lambda text, name=name: registry.parse_text(text, name)) for name in registry.READERS},
}
VALUE_PARSERS = {"injection_scan_text": injection_detection.injection_scan_text, "_stringify": action_parsing._stringify, "read_hosts": lockdown.read_hosts,
                 "skill_install_arg": lambda value: action_parsing.skill_install_arg("skill_install", {"name": "x", "code": value, "permissions": value})}


def test_no_parser_raises_on_any_text():
    source, raised = random.Random(20261217), {}
    for _ in range(400):
        text = "".join(source.choice(PIECES) for _ in range(source.randint(1, 6)))
        value = source.choice([text, {"a": text, text: [text]}, *OTHER_TYPES])
        for parsers, given in ((TEXT_PARSERS, text), (VALUE_PARSERS, value)):
            for name, parser in parsers.items():
                try:
                    parser(given)
                except Exception as exc:
                    raised.setdefault(name, f"{type(exc).__name__} on {repr(given)[:120]}")
    assert raised == {}


def test_a_whole_number_is_its_value_its_ceiling_or_nothing():
    assert [whole_numbers.whole_number(text, 100) for text in ("007", "0", "\u0661\u0662", "100", "101", LONG, "0" * 5000)] == [7, 0, 12, 100, 100, 100, 0]
    assert [whole_numbers.whole_number(text, 100) for text in ("", "\u00b2", "-1", " 1", "1.0", "1_0", "x")] == [None] * 7
    assert whole_numbers.load_json(f"[{LONG}, -{LONG}, 12]") == [float("inf"), float("-inf"), 12]


@pytest.mark.parametrize("odd", ["~\x00", "~\ud800/x", "~nobody\x00/x", "$HOME/\ud800"])
def test_a_protected_path_is_still_found_beside_a_path_no_file_can_have(odd, tmp_path, monkeypatch):
    from plugins.blackbox.detection import detect_custom_fileaccess
    monkeypatch.setenv("HOME", str(tmp_path))
    found = detect_custom_fileaccess("terminal", {"command": f"cat {odd} ~/.ssh/id_rsa"}, ["~/.ssh/*"])
    assert found, odd
