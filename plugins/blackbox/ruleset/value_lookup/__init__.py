"""``lookup_value(value)``: what the threat graph says about one exact value (the engine's ``threats.lookup``,
engine SDK I1).

Usage::

    answer = ruleset.lookup_value("evil.example")            # a domain, an address, a URL, a hash, a wallet…
    answer = ruleset.lookup_value("npm:left-pad@1.3.0")       # a package: ecosystem:name@version
    answer.found, answer.outcome, answer.identifier, answer.rule

The value is read as every IOC type it is well-formed as (``kernel.threat_ids``) — or as a package — and the
compiled ruleset is asked (``Ruleset.ioc_rules`` / ``dependency_rules`` / ``package_rules``: the live lookup first, the
compiled rules after). ``outcome`` is ``hit``, ``clean`` or ``could-not-tell``: a lookup that could not tell is said
so, never read as clean (LES-PENDING-6de9d4). Exact values only: never a substring search (LES-186).

What is checked, and said: :mod:`.reading` says what a value could be (BB-PENDING-702925, BB-290: a bare package name
read as a domain only, and a package asked about with a version, answered "not listed" while the hook blocked them). A
version is checked against every rule that covers it (``threat_ids.package_rules``). ``checked`` names every check made
("npm package", "domain", …), ``matches`` every identifier that matched, the one that judges first, and ``hint`` asks for
``ecosystem:name@version`` whenever the check was not exact. A value no check covers is could-not-tell with the reason
(:data:`NO_KIND`): never a check claimed that was not made.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ...kernel import threat_ids
from ..live import CLEAN, COULD_NOT_TELL, HIT, LookupAnswer
from . import reading
from .reading import Package

#: The hint an answer carries when its check was not the exact one.
EXACT_HINT = "give ecosystem:name@version for an exact check"
#: The longest value looked up: a longer one is not read, and its answer is could-not-tell (never its first part's).
MAX_VALUE_CHARS = 2048
#: Why a value was not looked up.
TOO_LONG = f"the value is longer than {MAX_VALUE_CHARS} characters, so it was not read"
NO_KIND = threat_ids.NOTHING_CHECKED


@dataclass(frozen=True)
class ValueLookup:
    """What the graph says about one value: ``found``, the ``outcome``, the ``identifier`` matched and its ``rule``."""

    value: str
    found: bool = False
    outcome: str = CLEAN
    identifier: str = ""
    rule: Optional[Mapping[str, Any]] = None
    reason: str = ""
    #: Every check made: "<ecosystem> package" for each ecosystem asked, then the indicator types ("domain", …).
    checked: tuple[str, ...] = ()
    #: Every identifier that matched (several ecosystems may list one name).
    matches: tuple[str, ...] = ()
    #: :data:`EXACT_HINT` when the check was not an exact ``ecosystem:name@version``, else "".
    hint: str = ""
    #: Nothing was asked because of the VALUE itself (no check covers it): the asker's to correct, no fault of the graph.
    unreadable: bool = False


class UnreadableValue(LookupError):
    """A lookup that could not tell because of the value itself, for a caller that raises (``engine.threat_lookup``):
    a graph that could not be asked is a plain :class:`LookupError`."""


def lookup_value(value: str, *, config: Any = None) -> ValueLookup:
    """The graph's answer for *value* (module doc)."""
    from ... import ruleset   # the package entry's ruleset (compiled once, shared); read at call time
    text = str(value or "").strip()
    if len(text) > MAX_VALUE_CHARS:   # an unread value has not been checked (LES-PENDING-d0a9dd)
        return ValueLookup(text[:MAX_VALUE_CHARS], outcome=COULD_NOT_TELL, reason=TOO_LONG, unreadable=True)
    read = reading.read(text)
    if not read.packages and not read.identifiers:
        return ValueLookup(text, outcome=COULD_NOT_TELL, reason=NO_KIND, unreadable=True)
    rules = ruleset.get(config)
    versioned = [package for package in read.packages if package.version]
    named = [(package.ecosystem, package.name) for package in read.packages if not package.version]
    answers = [ask(asked) for ask, asked in ((lambda asked: _versions(rules, asked), versioned), (rules.package_rules, named),
                                             (rules.ioc_rules, list(read.identifiers))) if asked]
    found = {key: rule for answer in answers for key, rule in answer.rules.items()}
    checked, hint = _checked(read), "" if read.exact else EXACT_HINT
    if found:
        matches = sorted(found, key=lambda key: (threat_ids.package_rules.precedence(key, found[key]), key))
        return ValueLookup(text, True, HIT, matches[0], found[matches[0]], checked=checked, matches=tuple(matches), hint=hint)
    unknown = [answer for answer in answers if answer.outcome == COULD_NOT_TELL]
    return ValueLookup(text, False, COULD_NOT_TELL if unknown else CLEAN, reason=getattr(unknown[0], "reason", "") if unknown else "",
                       checked=checked, hint=hint)


def _versions(rules: Any, packages: list[Package]) -> LookupAnswer:
    """The rules that cover each of *packages* at its version, an exact one or an npm range: the version's own in any
    spelling of the release, the whole package's (``@*``), and each listed version a range could install."""
    spellings = {package: _spellings(package.ecosystem, package.version) for package in packages}
    answer = rules.dependency_rules([(package.ecosystem, package.name, version)
                                     for package, written in spellings.items() for version in (*written, "*")])
    covering = {}
    for package, written in spellings.items():
        prefix = threat_ids.dependency_key(package.ecosystem, package.name, "")
        covering |= {key: rule for key, rule in answer.rules.items() if key.rpartition("@")[0] + "@" == prefix
                     and any(threat_ids.package_rules.affects(rule, package.ecosystem, version) for version in written)}
    return LookupAnswer(covering, answer.outcome, getattr(answer, "reason", ""))


def _spellings(ecosystem: str, version: str) -> list[str]:
    """Every spelling of *version*, the given one first: the ecosystem's (``threat_ids.version_spellings``), and with or
    without the ``v`` or ``=`` people write before a number."""
    bare = version.lstrip("=").lstrip("vV")
    written = [version, *([bare, f"v{bare}"] if reading.EXACT_VERSION.fullmatch(version) else [])]
    return list(dict.fromkeys(spelling for one in written for spelling in threat_ids.version_spellings(ecosystem, one)))


def _checked(read: reading.Reading) -> tuple[str, ...]:
    kinds = [f"{package.ecosystem} package" for package in read.packages]
    return tuple(dict.fromkeys(kinds + [ident.split(":", 2)[1] for ident in read.identifiers]))


__all__ = ["EXACT_HINT", "MAX_VALUE_CHARS", "NO_KIND", "TOO_LONG", "UnreadableValue", "ValueLookup", "lookup_value"]
