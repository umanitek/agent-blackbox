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

What is checked, and said (BB-PENDING-702925: a bare package name read as a domain only answered "not listed" while
the hook blocked the npm package): ``ecosystem:name@version`` is the exact check; ``ecosystem:name`` that ecosystem,
any version; a bare name shaped like a package (:data:`PACKAGE_NAME`) in every ecosystem the graph holds, any
version, and as a domain too only when it is a plausible one (its last label a public suffix, or a reserved name);
anything else as the indicators it is. ``checked`` names every check made ("npm package", "domain", …), ``matches``
every identifier that matched, and ``hint`` asks for ``ecosystem:name@version`` whenever the check was not exact:
never a check claimed that was not made.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ...kernel import public_suffix, threat_ids
from ..live import CLEAN, COULD_NOT_TELL, HIT

#: A package written ``ecosystem:name@version`` (a scoped npm name keeps its ``@scope/``), for an ecosystem Blackbox
#: names a dependency in (``threat_ids.PACKAGE_ECOSYSTEMS``): ``https://user@host`` or ``mailto:a@b`` is never a package.
PACKAGE = re.compile(r"^(" + "|".join(map(re.escape, threat_ids.PACKAGE_ECOSYSTEMS)) + r"):(@?[^@\s]+)@([^@\s]+)$",
                     re.IGNORECASE)
#: ``ecosystem:name`` with no version: that ecosystem, any version.
PACKAGE_ANY_VERSION = re.compile(r"^(" + "|".join(map(re.escape, threat_ids.PACKAGE_ECOSYSTEMS)) + r"):(@?[^@\s:]+)$",
                                 re.IGNORECASE)
#: A bare name a package registry could hold (npm's ``@scope/name``, PyPI's dots and dashes): letters, digits,
#: ``.``, ``-``, ``_``, starting with a letter or digit. An address, a URL or a hash is read as an indicator.
PACKAGE_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$", re.IGNORECASE)
#: Names reserved for documentation and private networks (RFC 2606, 6761, 6762): domains, though no public suffix lists them.
RESERVED_SUFFIXES = frozenset({"example", "test", "invalid", "localhost", "local", "onion", "internal", "arpa"})
#: The hint an answer carries when its check was not the exact one.
EXACT_HINT = "give ecosystem:name@version for an exact check"
#: The longest value looked up: a longer one is not read, and its answer is could-not-tell (never its first part's).
MAX_VALUE_CHARS = 2048
#: Why a value was not looked up.
TOO_LONG = f"the value is longer than {MAX_VALUE_CHARS} characters, so it was not read"
NO_KIND = "not a value the threat graph holds (a domain, an address, a URL, a hash, a wallet or ecosystem:name@version)"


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


def _ioc_identifiers(value: str) -> list[str]:
    found = []
    for ioc_type in threat_ids.IOC_TYPES:
        canonical = threat_ids.normalize_ioc_value(ioc_type, value)
        if threat_ids.ioc_value_is_well_formed(ioc_type, canonical):
            found.append(threat_ids.ioc_identifier(ioc_type, value))
    return found


def _plausible_domain(name: str) -> bool:
    """Whether *name* could be a domain someone means: a dot, and a last label that is a public suffix or a reserved
    name. An unreadable suffix list answers yes (both are then checked: never a check left out)."""
    if "." not in name:
        return False
    suffixes = public_suffix.load().rules
    last = name.lower().rstrip(".").rpartition(".")[2]
    return not suffixes or last in suffixes or last in RESERVED_SUFFIXES


def _checks(text: str) -> tuple[list[tuple[str, str]], list[str], bool]:
    """(packages to check any version, indicator identifiers to check, whether the check is exact) for *text*."""
    named = PACKAGE_ANY_VERSION.match(text)
    if named:
        return [(named.group(1).lower(), named.group(2))], [], False
    identifiers = _ioc_identifiers(text)
    domains = [ident for ident in identifiers if ident.startswith("ioc:domain:")]
    if not PACKAGE_NAME.match(text) or len(domains) < len(identifiers):   # an address, a URL, a hash: an indicator
        return [], identifiers, True
    packages = [(ecosystem, text) for ecosystem in threat_ids.PACKAGE_ECOSYSTEMS]
    return packages, (domains if _plausible_domain(text) else []), False


def _checked(packages: list[tuple[str, str]], identifiers: list[str]) -> tuple[str, ...]:
    kinds = [f"{ecosystem} package" for ecosystem, _name in packages]
    kinds += [ident.split(":", 2)[1] for ident in identifiers]
    return tuple(dict.fromkeys(kinds))


def lookup_value(value: str, *, config: Any = None) -> ValueLookup:
    """The graph's answer for *value* (module doc)."""
    from ... import ruleset   # the package entry's ruleset (compiled once, shared); read at call time
    text = str(value or "").strip()
    if len(text) > MAX_VALUE_CHARS:   # an unread value has not been checked (LES-PENDING-d0a9dd)
        return ValueLookup(text[:MAX_VALUE_CHARS], outcome=COULD_NOT_TELL, reason=TOO_LONG)
    exact = PACKAGE.match(text)
    if exact:
        return _exact_package(ruleset.get(config), text, exact)
    packages, identifiers, is_exact = _checks(text)
    if not packages and not identifiers:
        return ValueLookup(text, reason=NO_KIND)
    rules = ruleset.get(config)
    answers = ([rules.package_rules(packages)] if packages else []) + ([rules.ioc_rules(identifiers)] if identifiers else [])
    found = {key: rule for answer in answers for key, rule in answer.rules.items()}
    checked, hint = _checked(packages, identifiers), "" if is_exact else EXACT_HINT
    if found:
        first = next(iter(found))
        return ValueLookup(text, True, HIT, first, found[first], checked=checked, matches=tuple(found), hint=hint)
    unknown = [answer for answer in answers if answer.outcome == COULD_NOT_TELL]
    return ValueLookup(text, False, COULD_NOT_TELL if unknown else CLEAN, reason=getattr(unknown[0], "reason", "") if unknown else "",
                       checked=checked, hint=hint)


def _exact_package(rules: Any, text: str, package: Any) -> ValueLookup:
    """``ecosystem:name@version``: the exact check the hook makes (its version, and the whole-package rule)."""
    ecosystem, name, version = package.group(1).lower(), package.group(2), package.group(3)
    answer = rules.dependency_rules([(ecosystem, name, version)])
    key = threat_ids.dependency_key(ecosystem, name, version)
    checked = (f"{ecosystem} package",)
    if key in answer.rules:
        return ValueLookup(text, True, HIT, key, answer.rules[key], checked=checked, matches=(key,))
    outcome = COULD_NOT_TELL if answer.outcome == COULD_NOT_TELL else CLEAN
    return ValueLookup(text, False, outcome, reason=getattr(answer, "reason", ""), checked=checked)


__all__ = ["EXACT_HINT", "MAX_VALUE_CHARS", "NO_KIND", "TOO_LONG", "ValueLookup", "lookup_value"]
