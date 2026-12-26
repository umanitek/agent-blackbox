"""What a looked-up value could be: the packages and the indicators to ask the graph for.

Usage::

    read = reading.read("npm:left-pad@1.3.0")   # .packages == (Package("npm", "left-pad", "1.3.0"),), .exact
    read = reading.read("bob@mail.example")     # nothing: no check covers it, so its answer is could-not-tell

The forms (each is held by ``tests/plugins/test_blackbox_lookup_every_version.py``):

* ``ecosystem:name@version``: that package at that version. A tag (``@latest``) or a range not read here: any version.
* ``ecosystem:name``: that package, any version.
* ``name@version``: in every ecosystem, only when what follows the ``@`` is a version: ``bob@163.com`` and
  ``root@10.0.0.1`` are not packages.
* a bare name shaped like a package: in every ecosystem, any version, and as a domain too when it is a plausible one.
* anything else: the indicators it is well-formed as (an address, a URL, a hash, a wallet).

A PyPI name is read without its ``[extras]``, which only PyPI has. The patterns say what a name and a version may hold,
in ASCII, for every ecosystem (a PyPI epoch ``1!2.0``, ``+local``, ``+incompatible``, a ``~``). With any other character
(a ``;`` or a zero-width space that came along when it was copied), and in a form not read here (``pypi:x==1.0``, an npm
alias, a git address), there is nothing to ask for: never the answer for another package. They say how each may end too,
for a value copied with the full stop of its sentence: ``npm:name.`` is no name, and ``npm:name@1.0.0.`` no exact version
(any version is asked for). A domain may end in a full stop; a URL is asked for with and without one.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from ...kernel import public_suffix, threat_ids

_ECOSYSTEM = re.compile(r"(" + "|".join(map(re.escape, threat_ids.PACKAGE_ECOSYSTEMS)) + r"):(.+)", re.IGNORECASE)
#: ``name@version``; a scoped npm name keeps its ``@scope/``. The version may hold spaces (``>=1 <2``).
_AT_VERSION = re.compile(r"(@?[^@\s]+)@(\S(?:.*\S)?)")
_EXTRAS = re.compile(r"([a-z0-9][a-z0-9._-]*+) *+\[[a-z0-9._, -]*+\](.*)", re.IGNORECASE | re.ASCII)
#: A name in its registry: what it may hold, and how it may end. A ``/`` in npm only after a ``@scope``; a path for Go and
#: Composer; ``group:artifact`` for Maven; Homebrew's ``gtk+``.
_ANY_NAME = re.compile(r"[a-z0-9_-](?:[a-z0-9._~+/-]*[a-z0-9_-])?", re.IGNORECASE | re.ASCII)
_NAMES = {
    "npm": re.compile(r"(?:@[a-z0-9._~-]+/)?[a-z0-9_-](?:[a-z0-9._~-]*[a-z0-9_-])?", re.IGNORECASE | re.ASCII),
    "pypi": re.compile(r"[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?", re.IGNORECASE | re.ASCII),
    "homebrew": re.compile(r"[a-z0-9](?:[a-z0-9._+/-]*[a-z0-9+])?", re.IGNORECASE | re.ASCII),
    "maven": re.compile(r"[a-z0-9_-](?:[a-z0-9._~+/:-]*[a-z0-9_-])?", re.IGNORECASE | re.ASCII),
}
#: One version, a tag or a range, in any ecosystem's writing. No ``:``, ``/`` or ``@``: an npm alias, a git or a file
#: address names another source, not a version of this package.
_VERSION_TEXT = re.compile(r"[a-z0-9.+_!~^*<>=|,()\[\] -]+", re.IGNORECASE | re.ASCII)
#: One exact version, as every ecosystem writes it. Anything else after the ``@`` is a range or a tag: which version it
#: installs is known here only for an npm range (``threat_ids.versions``).
EXACT_VERSION = re.compile(r"=*v?[0-9](?:(?:[a-z0-9+_!~-]|\.(?!\.))*[a-z0-9])?", re.IGNORECASE | re.ASCII)
#: An exact version where no ecosystem says that it is one: a whole number, or numbers with dots and what follows them.
_SURELY_A_VERSION = re.compile(r"=*v?[0-9]++(?:(?:\.[0-9]++)++(?:[a-z0-9.+_!~-]*[a-z0-9])?)?", re.IGNORECASE | re.ASCII)
#: A bare name a package registry could hold (npm's ``@scope/name``, PyPI's dots and dashes): letters, digits,
#: ``.``, ``-``, ``_``, starting with a letter or digit and not ending in a ``.``. An address, a URL or a hash is read as an indicator.
PACKAGE_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9](?:[a-z0-9._-]*[a-z0-9_-])?", re.IGNORECASE | re.ASCII)
#: What a sentence puts after an address or a URL it names; a URL may end in each of them itself.
_AFTER_A_VALUE = ".,;:!?)]}>'\""
#: Names reserved for documentation and private networks (RFC 2606, 6761, 6762): domains, though no public suffix lists them.
RESERVED_SUFFIXES = frozenset({"example", "test", "invalid", "localhost", "local", "onion", "internal", "arpa"})


@dataclass(frozen=True)
class Package:
    """One package to ask for; *version* "" = any version."""

    ecosystem: str
    name: str
    version: str = ""


@dataclass(frozen=True)
class Reading:
    """What to ask the graph for; *exact*: one package at one version, or indicators only."""

    packages: tuple[Package, ...] = ()
    identifiers: tuple[str, ...] = ()
    exact: bool = False


def read(text: str) -> Reading:
    """What *text* could be (module doc); an empty reading when no check covers it."""
    named = _ECOSYSTEM.fullmatch(text)
    if named:
        return _in_ecosystem(named[1].lower(), named[2])
    identifiers = _ioc_identifiers(text)
    domains = tuple(ident for ident in identifiers if ident.startswith("ioc:domain:"))
    if len(domains) < len(identifiers):   # an address, a URL, a hash: an indicator
        return Reading(identifiers=_with_the_bare_value(text, identifiers), exact=True)
    if domains and text.endswith("."):   # a domain's own full stop, or a sentence's after a package's name
        if not _plausible_domain(text):
            return Reading()
        text = text.rstrip(".")   # the same domain; the package of that name is asked for too
    name, ecosystems = _without_extras(text)
    at = _AT_VERSION.fullmatch(name)
    if at and PACKAGE_NAME.fullmatch(at[1]):
        return Reading(_each(ecosystems, at[1], at[2])) if _is_a_version(at[2]) else Reading()
    if not PACKAGE_NAME.fullmatch(name):
        return Reading(identifiers=identifiers, exact=True)
    return Reading(_each(ecosystems, name, ""), domains if _plausible_domain(name) else ())


def _in_ecosystem(ecosystem: str, rest: str) -> Reading:
    if ecosystem == "pypi":
        rest, _ = _without_extras(rest)
    at = _AT_VERSION.fullmatch(rest)
    name, version = (at[1], at[2]) if at else (rest, "")
    if not _NAMES.get(ecosystem, _ANY_NAME).fullmatch(name) or version and not _VERSION_TEXT.fullmatch(version):
        return Reading()
    packages = _each((ecosystem,), name, version)
    return Reading(packages, exact=bool(packages[0].version))


def _each(ecosystems: tuple[str, ...], name: str, version: str) -> tuple[Package, ...]:
    """*name* in each of *ecosystems*, at *version* where that is an exact one or a range read there, else any version."""
    exact = EXACT_VERSION.fullmatch(version)
    return tuple(Package(ecosystem, name, version if exact or threat_ids.versions.is_range(ecosystem, version) else "")
                 for ecosystem in ecosystems)


def _without_extras(text: str) -> tuple[str, tuple[str, ...]]:
    """``(text without a PyPI name's [extras], the ecosystems it may be in)``: only PyPI has extras."""
    extras = _EXTRAS.fullmatch(text)
    return (extras[1] + extras[2], ("pypi",)) if extras else (text, tuple(threat_ids.PACKAGE_ECOSYSTEMS))


def _is_a_version(text: str) -> bool:
    """Whether what follows a bare name's ``@`` is a version or a range, not the host of an address."""
    try:
        ipaddress.ip_address(text)
        return False
    except ValueError:
        pass
    if _SURELY_A_VERSION.fullmatch(text) or _VERSION_TEXT.fullmatch(text) and threat_ids.versions.is_range("npm", text):
        return not _plausible_domain(text)
    return False


def _ioc_identifiers(value: str) -> tuple[str, ...]:
    found = []
    for ioc_type in threat_ids.IOC_TYPES:
        canonical = threat_ids.normalize_ioc_value(ioc_type, value)
        if threat_ids.ioc_value_is_well_formed(ioc_type, canonical):
            found.append(threat_ids.ioc_identifier(ioc_type, value))
    return tuple(found)


def _with_the_bare_value(text: str, identifiers: tuple[str, ...]) -> tuple[str, ...]:
    """*identifiers* of *text*, and those of *text* without what a sentence put after it."""
    bare = text.rstrip(_AFTER_A_VALUE)
    return identifiers if bare == text else tuple(dict.fromkeys((*identifiers, *_ioc_identifiers(bare))))


def _plausible_domain(name: str) -> bool:
    """Whether *name* could be a domain someone means: a dot, and a last label that is a public suffix or a reserved
    name. An unreadable suffix list answers yes (both are then checked: never a check left out)."""
    if "." not in name:
        return False
    suffixes = public_suffix.load().rules
    last = name.lower().rstrip(".").rpartition(".")[2]
    return not suffixes or last in suffixes or last in RESERVED_SUFFIXES


__all__ = ["EXACT_VERSION", "Package", "Reading", "read"]
