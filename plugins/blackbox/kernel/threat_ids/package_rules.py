"""Which of the graph's rules cover a package at a version, and which of them judges it: the ONE definition the hook's
install check, its lockfile check and the threat lookup read (LES-137).

Several rules can cover one install: the version's own (in any spelling), the whole package's (``@*``), and each
listed version an npm range could install. One finding is made of them, the strongest rule first, never merely the
closest. Which of them blocks depends on the person's settings, so the hook is handed every one of them (:func:`judged`)
and lets one that blocks stand for the install: a rule that only flags must not hide it.

Usage::

    asked = package_rules.candidates("npm", "foo", "1.0.0")          # what to ask the ruleset for
    keys = package_rules.covering(rules, "npm", "foo", "1.0.0")      # its answer's keys, the one that judges first
    keys = package_rules.possible(rules, "npm", "foo", "latest")     # the listed versions it could turn out to be
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from .. import threat_ids   # its own package, still loading here: read at call time only
from ..constants import KIND_VULNERABILITY

#: The kinds that never block while their permission has its default (``guard.hooks._would_block``).
FLAGGING_KINDS = frozenset({KIND_VULNERABILITY, "flag-only", "historical"})
#: ``Finding.matched``/``source``: an install that names no version of a package with listed versions (BB-315); it only flags.
VERSION_UNKNOWN = "package-version-unknown"
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def candidates(ecosystem: str, name: str, version: str) -> list[tuple[str, str, str]]:
    """What to ask a ruleset for: the version in every spelling of the release (PyPI: 1 == 1.0 == 1.0.0), the given one
    first, then the whole package. With no *version*, the whole package alone."""
    exact = threat_ids.version_spellings(ecosystem, version) if version else []
    return [(ecosystem, name, spelling) for spelling in (*exact, "*")]


def asked(ecosystem: str, name: str, version: str) -> list[tuple[str, str, str]]:
    """:func:`candidates` for an install written in a command: every listed version too when its own can not be told."""
    every = [(ecosystem, name, threat_ids.ANY_VERSION)] if version_unknown(ecosystem, version) else []
    return candidates(ecosystem, name, version) + every


def affects(rule: Mapping[str, Any], ecosystem: str, version: str) -> bool:
    """Whether *rule* covers *version*: one that lists the versions it affects (``affectedVersions``, a bb package
    record's) covers only those, in every spelling, and a range that could install one. Every other rule, and an
    install with no version (the protective reading), is covered."""
    listed = rule.get("affectedVersions")
    return (not listed or not version or any(spelling in listed for spelling in threat_ids.version_spellings(ecosystem, version))
            or any(threat_ids.versions.admits(ecosystem, version, one) for one in listed))


def is_verified(rule: Mapping[str, Any]) -> bool:
    """Whether *rule* is the verified graph's, so it may block. An UNTAGGED rule is (rules built before tier tagging
    were always verified); a tag this build does not know is not (fail closed on trust, LES-011)."""
    return str(rule.get("source") or "public").strip().lower() == "public"


def precedence(key: str, rule: Mapping[str, Any]) -> tuple[bool, bool, int, bool]:
    """The sort key that puts the rule that judges first: verified before community, a kind that blocks before one that
    only flags, the graver severity, then the version's own rule before the whole package's."""
    return (not is_verified(rule), rule.get("kind") in FLAGGING_KINDS,
            _SEVERITY_ORDER.get(str(rule.get("severity", "high")).lower(), len(_SEVERITY_ORDER)), key.endswith("@*"))


def covering(rules: Mapping[str, Mapping[str, Any]], ecosystem: str, name: str, version: str) -> list[str]:
    """The keys among *rules* (``dependency_key`` → rule) that cover *name* at *version* (exact, an npm range, or ""),
    the one that judges it first; the given spelling first among equals."""
    keys = [threat_ids.dependency_key(*candidate) for candidate in candidates(ecosystem, name, version)]
    if version:
        keys += sorted(threat_ids.keys_in_ranges(rules, threat_ids.version_ranges([(ecosystem, name, version)])))
    return sorted((key for key in dict.fromkeys(keys) if key in rules and affects(rules[key], ecosystem, version)),
                  key=lambda key: precedence(key, rules[key]))


def version_unknown(ecosystem: str, version: str) -> bool:
    """Whether what an install of *version* brings can not be told here: none named, ``*``, a tag (``latest``), or a
    range of an ecosystem whose ranges are not read (cargo's ``1`` is any 1.x). An npm range is judged by the listed
    versions it admits, and Homebrew's ``@3.11`` is part of the formula's name."""
    text = version.strip()
    if text in ("", "*"):
        return True
    if ecosystem == "npm":
        return threat_ids.versions.parse(threat_ids.versions.canonical(ecosystem, text)) is None and not threat_ids.versions.is_range(ecosystem, text)
    if ecosystem in ("cargo", "go"):
        return threat_ids.versions.parse(text) is None
    return ecosystem != "homebrew" and not text.lstrip("=vV")[:1].isdigit()


def possible(rules: Mapping[str, Mapping[str, Any]], ecosystem: str, name: str, version: str) -> list[str]:
    """The listed versions, among *rules*, that an install of unknown version (:func:`version_unknown`) could bring, the
    one whose rule would judge first first: of a rule for one version, and of one record that lists several
    (``affectedVersions``). A rule for every version names none, and hides none: the person may have switched it off."""
    if not version_unknown(ecosystem, version):
        return []
    keys = threat_ids.keys_in_ranges(rules, threat_ids.version_ranges([(ecosystem, name, threat_ids.ANY_VERSION)]))
    keys.sort(key=lambda key: (precedence(key, rules[key]), key))
    return list(dict.fromkeys(one for key in keys for one in (
        rules[key].get("affectedVersions") or () if key.endswith("@*") else (key.rpartition("@")[2],))))


def judged(rules: Mapping[str, Mapping[str, Any]], packages: Sequence[tuple[str, str, str]], *,
           in_command: bool = False) -> list[dict[str, int]]:
    """What to make a finding of: for each rule that comes first for one of *packages* ``(ecosystem, name, version)``,
    that key and then every other key covering those packages, each with the index of the first package it covers.
    *in_command*: they are named in an install command, where a rule that lists its versions does not judge a version
    that can not be told (:func:`possible` names them, and it is flagged; BB-315). A file's range keeps being judged."""
    out: dict[str, dict[str, int]] = {}
    for index, package in enumerate(packages):
        keys = covering(rules, *package)
        if in_command and version_unknown(package[0], package[2]):
            keys = [key for key in keys if not rules[key].get("affectedVersions")]
        for key in keys:
            out.setdefault(keys[0], {}).setdefault(key, index)
    return list(out.values())


__all__ = ["FLAGGING_KINDS", "VERSION_UNKNOWN", "affects", "asked", "candidates", "covering", "is_verified", "judged",
           "possible", "precedence", "version_unknown"]
