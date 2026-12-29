"""``blackbox lookup <value>`` asks the engine's threat lookup about one value: the assistant's way to look a package,
domain or address up now that the rule map is closed to agents (decided after the 1.10 review).

Contracts:
- it asks the engine (``threats.lookup``, through the bundled SDK: an agent's client when the program holds no owner
  key, which the engine rate-limits) and says whether the value is listed, in which graph, how severe;
- a value not listed is said as not listed (exit 0); a LISTED value exits 1, so a script can branch on it; an engine that
  does not run, or a graph it could not ask, is could-not-tell (exit 3), never "not listed"; too many lookups says when
  to try again (exit 4);
- anything else that goes wrong is could-not-tell (exit 3), never Python's own exit 1 (= LISTED), and ``--help``
  lists every code (the re-check sweep; red on d1d71b174b).
"""

from __future__ import annotations

import argparse
from types import SimpleNamespace

import pytest
from _blackbox_loader import load_blackbox

cli = load_blackbox("cli")
bundled_sdk = load_blackbox("kernel.bundled_sdk")


def _run(monkeypatch, capsys, lookup=None, running=True) -> tuple[int, str]:
    errors = bundled_sdk.client().errors
    engine = SimpleNamespace(running=running, threats=SimpleNamespace(lookup=lookup))
    fake_sdk = SimpleNamespace(connect=lambda **kwargs: engine, errors=errors)
    monkeypatch.setattr(bundled_sdk, "client", lambda: fake_sdk)
    parser = argparse.ArgumentParser()
    cli.setup_cli(parser)
    args = parser.parse_args(["lookup", "evil.example"])
    code = args.func(args)
    return code, capsys.readouterr().out


def test_a_listed_value_is_named_with_its_graph_and_severity(monkeypatch, capsys):
    match = SimpleNamespace(value="evil.example", found=True, tier="verified", category="ioc", severity="high", title="C2 server")
    code, out = _run(monkeypatch, capsys, lookup=lambda value: match)
    assert code == 1 and "evil.example" in out and "LISTED" in out and "verified" in out and "high" in out


def test_a_value_not_listed_is_said_so(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, lookup=lambda value: SimpleNamespace(value=value, found=False, tier=None,
                                                                                    category=None, severity=None, title=None))
    assert code == 0 and "not listed" in out


def test_no_engine_is_could_not_tell_never_not_listed(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, running=False)
    assert code == 3 and "could not tell" in out and "not listed" not in out


@pytest.mark.parametrize("error_name, code_wanted", [("RateLimited", 4), ("BlackboxError", 3)])
def test_a_refused_or_failed_lookup_is_said_with_its_code(monkeypatch, capsys, error_name, code_wanted):
    errors = bundled_sdk.client().errors

    def refused(value):
        raise getattr(errors, error_name)("too many lookups; try again in 7 s" if error_name == "RateLimited" else "graph down")
    code, out = _run(monkeypatch, capsys, lookup=refused)
    assert code == code_wanted and "not listed" not in out


@pytest.mark.parametrize("failure", [OSError("connection reset"), RuntimeError("an SDK bug"), ValueError("bad answer")])
def test_an_unexpected_error_is_could_not_tell_never_exit_1(monkeypatch, capsys, failure):
    """An uncaught exception ends a Python program with exit 1, which is LISTED here: a script would read a crash as
    a listed value. Anything the lookup did not expect is could-not-tell (3), and says so (the re-check sweep)."""
    def failing(value):
        raise failure
    code, out = _run(monkeypatch, capsys, lookup=failing)
    assert code == 3 and "could not tell" in out and "not listed" not in out


def test_the_help_lists_every_exit_code():
    parser = argparse.ArgumentParser()
    cli.setup_cli(parser)
    lookup = next(action for action in parser._subparsers._group_actions[0].choices.items() if action[0] == "lookup")[1]
    shown = lookup.format_help()
    for code, words in ((0, "not listed"), (1, "LISTED"), (3, "could not tell"), (4, "too many")):
        assert f"{code}" in shown and words in shown, (code, shown)


def test_a_bare_name_says_what_it_was_checked_as_which_ecosystem_matched_and_the_hint(monkeypatch, capsys):
    """BB-PENDING-702925: the answer names the ecosystem(s) that matched, or every check made when none did, and an
    answer that was no exact ecosystem:name@version check gives the hint for one."""
    hint = "give ecosystem:name@version for an exact check"
    match = SimpleNamespace(value="noblox.js-proxy", found=True, tier="verified", category="dependency", severity="critical",
                            title="malicious", matches=("dep:npm:noblox.js-proxy@*",), checked=("npm package", "pypi package"),
                            hint=hint)
    code, out = _run(monkeypatch, capsys, lookup=lambda value: match)
    assert code == 1 and "LISTED" in out and "npm" in out and hint in out
    miss = SimpleNamespace(value="left-pad-proxy", found=False, tier=None, category=None, severity=None, title=None,
                           matches=(), checked=("npm package", "pypi package", "domain"), hint=hint)
    code, out = _run(monkeypatch, capsys, lookup=lambda value: miss)
    assert code == 0 and "not listed" in out and "npm package" in out and "pypi package" in out and "domain" in out
    assert hint in out
