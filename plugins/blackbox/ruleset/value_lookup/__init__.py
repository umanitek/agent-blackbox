"""``lookup_value(value)``: what the threat graph says about one exact value (the engine's ``threats.lookup``,
engine SDK I1).

Usage::

    answer = ruleset.lookup_value("evil.example")            # a domain, an address, a URL, a hash, a wallet…
    answer = ruleset.lookup_value("npm:left-pad@1.3.0")       # a package: ecosystem:name@version
    answer.found, answer.outcome, answer.identifier, answer.rule

The value is read as every IOC type it is well-formed as (``kernel.threat_ids``) — or as a package — and the
compiled ruleset is asked (``Ruleset.ioc_rules`` / ``dependency_rules``: the live lookup first, the compiled rules
after). ``outcome`` is ``hit``, ``clean`` or ``could-not-tell``: a lookup that could not tell is said so, never read
as clean (LES-PENDING-6de9d4). Exact values only: never a substring search (LES-186).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from ...kernel import threat_ids
from ..live import CLEAN, COULD_NOT_TELL, HIT

#: A package written ``ecosystem:name@version`` (a scoped npm name keeps its ``@scope/``), for an ecosystem Blackbox
#: names a dependency in (``threat_ids.PACKAGE_ECOSYSTEMS``): ``https://user@host`` or ``mailto:a@b`` is never a package.
PACKAGE = re.compile(r"^(" + "|".join(map(re.escape, threat_ids.PACKAGE_ECOSYSTEMS)) + r"):(@?[^@\s]+)@([^@\s]+)$",
                     re.IGNORECASE)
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


def _ioc_identifiers(value: str) -> list[str]:
    found = []
    for ioc_type in threat_ids.IOC_TYPES:
        canonical = threat_ids.normalize_ioc_value(ioc_type, value)
        if threat_ids.ioc_value_is_well_formed(ioc_type, canonical):
            found.append(threat_ids.ioc_identifier(ioc_type, value))
    return found


def lookup_value(value: str, *, config: Any = None) -> ValueLookup:
    """The graph's answer for *value* (module doc)."""
    from ... import ruleset   # the package entry's ruleset (compiled once, shared); read at call time
    text = str(value or "").strip()
    if len(text) > MAX_VALUE_CHARS:   # an unread value has not been checked (LES-PENDING-d0a9dd)
        return ValueLookup(text[:MAX_VALUE_CHARS], outcome=COULD_NOT_TELL, reason=TOO_LONG)
    package = PACKAGE.match(text)
    identifiers = [] if package else _ioc_identifiers(text)
    if not package and not identifiers:
        return ValueLookup(text, reason=NO_KIND)
    rules = ruleset.get(config)
    if package:
        ecosystem, name, version = package.group(1).lower(), package.group(2), package.group(3)
        answer = rules.dependency_rules([(ecosystem, name, version)])
        keys = [threat_ids.dependency_key(ecosystem, name, version)]
    else:
        answer, keys = rules.ioc_rules(identifiers), identifiers
    for key in keys:
        if key in answer.rules:
            return ValueLookup(text, True, HIT, key, answer.rules[key])
    outcome = COULD_NOT_TELL if answer.outcome == COULD_NOT_TELL else CLEAN
    return ValueLookup(text, False, outcome, reason=getattr(answer, "reason", ""))


__all__ = ["MAX_VALUE_CHARS", "NO_KIND", "TOO_LONG", "ValueLookup", "lookup_value"]
