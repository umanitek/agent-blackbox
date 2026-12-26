"""Deterministic threat identifiers and URIs — the shared naming vocabulary.

Two independent nodes that see the same threat must compute the same
identifier (``dep:npm:pkg@1.2.3``, ``injection:<hash>``, ``ioc:domain:…``) so
they converge on one Threat knowledge asset. Byte-for-byte compatible with the
original TypeScript builders and the OpenClaw port (tests/parity pins it).

Usage: ``threat_ids.dependency_identifier("npm", "left-pad", "1.3.0")`` ·
``threat_ids.ioc_identifier("domain", "Evil.Example.")`` · ``threat_ids.report_uri(ident, reporter)``.
"""

from __future__ import annotations

import hashlib
import re
from typing import Iterable, Mapping, Optional

# IOC identifiers (network + crypto indicators) live in :mod:`.ioc`; re-exported here so
# ``threat_ids.ioc_identifier`` and the other names keep working for every caller.
from ..whole_numbers import plain_digits
from . import manager_spellings  # how a command may spell a package manager, its options and its verb (BB-330)
from . import package_rules  # which rules cover a package, and which one judges it
from . import versions  # version ranges: versions.is_range / versions.admits (FIX-0568)
from .address_spellings import bracketed_url_hosts, written_address  # an address written another way (E12)
from .private_hosts import PRIVATE_NAME_SUFFIXES, is_private_name, names_private_host  # never shared (N9)
from .ioc import (  # re-exported: listed in __all__
    ADDRESS_TYPES,
    IOC_TYPES,
    EVM_ADDRESS_RE,
    EVM_ADDRESS_WRITTEN_RE,
    MAX_IOC_VALUE_CHARS,
    entity_iri,
    ioc_identifier,
    ioc_value_is_well_formed,
    is_rule_value,
    normalize_ioc_value,
    parse_ioc_identifier,
)

__all__ = [
    "ADDRESS_TYPES",
    "EVM_ADDRESS_RE",
    "EVM_ADDRESS_WRITTEN_RE",
    "HEX64_PATTERN",
    "IOC_TYPES",
    "MAX_IOC_VALUE_CHARS",
    "NOTHING_CHECKED",
    "PACKAGE_ECOSYSTEMS",
    "PRIVATE_NAME_SUFFIXES",
    "SELF_PROTECTION",
    "bracketed_url_hosts",
    "canonical_package_name",
    "category_for",
    "dependency_identifier",
    "dependency_key",
    "dispute_subject",
    "entity_iri",
    "escalation_identifier",
    "fileaccess_identifier",
    "in_version_range",
    "injection_identifier",
    "ioc_identifier",
    "ioc_value_is_well_formed",
    "is_agent_address",
    "is_hex64",
    "is_private_name",
    "is_rule_value",
    "is_self_protection",
    "keys_in_ranges",
    "manager_spellings",
    "names_private_host",
    "normalize_ioc_value",
    "package_rules",
    "parse_dependency_identifier",
    "parse_ioc_identifier",
    "report_uri",
    "retraction_subject",
    "skill_artifact_identifier",
    "skill_content_sha256",
    "skill_registry_identifier",
    "skill_shape_identifier",
    "skill_version_identifier",
    "slug",
    "stable_hash",
    "threat_uri",
    "version_ranges",
    "version_spellings",
    "versions",
    "written_address",
]

# ---------------------------------------------------------------------------
# Hashing / slugs / URIs
# ---------------------------------------------------------------------------


#: 64 lowercase hex characters — what a SHA-256 digest and an Ed25519 public key both look like.
HEX64_PATTERN = r"[0-9a-f]{64}"
_HEX64 = re.compile(HEX64_PATTERN)


def is_hex64(value: object) -> bool:
    """Whether *value* is exactly 64 lowercase hex characters (a sha256 digest, or a signing
    key as Blackbox writes it) and nothing else — no upper case, no ``0x``, no trailing newline.

    THE check: it was spelled out in ten places, and the one written ``^…$`` with ``match``
    accepted a trailing newline. Usage: ``if not threat_ids.is_hex64(digest): refuse``."""
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def stable_hash(value: str, length: int = 24) -> str:
    """SHA-256 hex digest of *value*, truncated to *length* chars."""
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:length]   # total: any text has an id


_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


def slug(value: str) -> str:
    """Lowercase, replace runs of non ``[a-z0-9._-]`` with ``-``, cap at 96 chars."""
    lowered = _SLUG_RE.sub("-", str(value).lower())
    trimmed = lowered.strip("-")[:96]   # WHY not ``-+$``: tried from every dash of a run, it read the run again each time
    return trimmed or "unknown"


# The legacy ``urn:guardian:`` subject schemes (and ontology IRI in
# kernel/constants.py) remain byte-stable so the already-published threat corpus stays
# addressable and queryable.
def threat_uri(identifier: str) -> str:
    """Stable curated-threat subject URI for a threat *identifier*."""
    return f"urn:guardian:threat:{slug(identifier)}"


def report_uri(identifier: str, agent_address: str) -> str:
    """Per-submitter namespaced report subject URI.

    SWM root entities are first-writer-wins, so each submitter's sighting of a
    threat gets its own subject: ``urn:guardian:report:{addrLower}:{h}`` where
    ``h`` is ``sha256(identifier)[:16]``. Counting distinct reporters of a
    threat therefore counts distinct namespaces. Raises ``ValueError`` for a
    blank address (no fallback identity, LES-003).
    """
    addr = str(agent_address or "").strip().lower()
    if not addr:
        # LES-003 / KI-003: a shared placeholder ("anonymous") would merge every
        # identity-less node onto one subject — refuse, never substitute.
        raise ValueError("a report subject needs a resolved reporter address")
    if not is_agent_address(addr):
        # KI-196: the address was the one free-text field a report carried.
        raise ValueError("a reporter address is an agent address (0x + 40 hex characters)")
    return f"urn:guardian:report:{addr}:{stable_hash(identifier, 16)}"


def dispute_subject(identifier: str, agent_address: str) -> str:
    """The subject of a reporter's DISPUTE of *identifier*: its report subject + ``:fp``
    (one per reporter and threat, beside the report). Writers and readers both use this."""
    return report_uri(identifier, agent_address) + ":fp"


def retraction_subject(identifier: str, agent_address: str) -> str:
    """The subject of a reporter's RETRACTION of *identifier*: its report subject + ``:retract``."""
    return report_uri(identifier, agent_address) + ":retract"


def is_agent_address(value: object) -> bool:
    """Whether *value* has the shape of a DKG agent address (an EVM address:
    ``0x`` + 40 hex characters). The reporter field of every statement that
    leaves a node, and of every row a reader counts, must have it (KI-196)."""
    return EVM_ADDRESS_RE.fullmatch(str(value or "").strip()) is not None


# ---------------------------------------------------------------------------
# Identifier builders
# ---------------------------------------------------------------------------


def canonical_package_name(ecosystem: str, name: str) -> str:
    """Canonicalize a package name so the same package always maps to one key.

    PyPI treats names case- AND separator-insensitively (PEP 503): ``Foo.Bar``,
    ``foo-bar`` and ``foo_bar`` are the same project, so runs of ``-_.`` collapse
    to a single ``-``. Every other ecosystem is only lowercased (npm is
    case-insensitive; RubyGems/cargo/go names are separator-*sensitive*, so
    collapsing there would wrongly merge distinct packages).
    """
    canon = name.strip().lower()
    if ecosystem.strip().lower() == "pypi":
        canon = re.sub(r"[-_.]+", "-", canon)
    return canon


#: The package ecosystems Blackbox names a dependency in (``detection.parse_dependency_installs`` names them so, a
#: person's package watch rule names one, a graph lookup reads ``ecosystem:name@version`` only for one of these): the ONE
#: vocabulary (LES-137).
PACKAGE_ECOSYSTEMS = ("npm", "pypi", "cargo", "rubygems", "homebrew", "go", "nuget", "maven", "composer")
#: Why a looked-up value could not be told when no check covers it; the lookup command says it too.
NOTHING_CHECKED = "nothing was checked: this is no domain, address, URL, hash or wallet, and no package written ecosystem:name@version"


def dependency_key(ecosystem: str, name: str, version: str) -> str:
    """The ruleset lookup key ``{ecosystem}:{canonical-name}@{version}``.

    Shared by the detector and the ruleset builder so a graph id and a live
    lookup are byte-identical for any spelling of the same package.
    """
    return f"{ecosystem.strip().lower()}:{canonical_package_name(ecosystem, name)}@{version.strip()}"


#: Possessive: the rest takes what the digits leave, so digits given back never make a match (they made it cost the
#: square of a long run of them).
_PYPI_RELEASE = re.compile(r"v?(\d++(?:\.\d++)*+)(.*)")


def version_spellings(ecosystem: str, version: str) -> list[str]:
    """Every spelling of *version* that names the same release, the given one first.

    PyPI (PEP 440) ignores a leading ``v``, leading zeros and trailing ``.0`` segments, so
    ``1``, ``1.0`` and ``v1.0.0`` are one release; a rule written with one spelling must
    match an install written with another. Identifiers keep their own spelling (they are
    signed and shared); only the lookup tries the equivalents. RubyGems the same
    (``Gem::Version#==``: ``1.0`` is ``1.0.0``, ``1.0.pre`` is ``1.0.0.pre``). npm: the release it installs
    too (``versions.canonical``: no build metadata, ``=`` or ``v``). Other ecosystems: as given.
    """
    given = version.strip()
    match = _PYPI_RELEASE.fullmatch(given.lower()) if ecosystem.strip().lower() in ("pypi", "rubygems") else None
    if not given or match is None:
        return list(dict.fromkeys([given, versions.canonical(ecosystem, given)]))
    parts = [plain_digits(part) or "0" for part in match.group(1).split(".")]   # text, never int(): any length
    while len(parts) > 1 and parts[-1] == "0":
        parts.pop()
    rest = match.group(2)
    spellings = [given] + [".".join(parts + ["0"] * pad) + rest for pad in range(4 - min(len(parts), 3))]
    return list(dict.fromkeys(spellings))


#: The version of a lookup candidate that asks for every version listed of its package.
ANY_VERSION = ""


def version_ranges(candidates: Iterable[tuple[str, str, str]]) -> dict[str, list[str]]:
    """``{"<ecosystem>:<canonical name>": [range, …]}`` for the ``(ecosystem, name, version)`` lookup
    candidates whose version is a range (``versions.is_range``): a lookup keeps every key
    :func:`in_version_range` admits — the listed versions the range could install (FIX-0568); :data:`ANY_VERSION` is a
    range that admits every one (BB-315)."""
    out: dict[str, list[str]] = {}
    for ecosystem, name, version in candidates:
        if version == ANY_VERSION or versions.is_range(ecosystem, version):
            out.setdefault(dependency_key(ecosystem, name, "").rstrip("@"), []).append(version)
    return out


def in_version_range(key: str, ranges: Mapping[str, list[str]]) -> bool:
    """Whether dependency lookup *key* (``eco:name@version``) names a version one of *ranges* admits."""
    package, _, version = key.rpartition("@")
    return any(spec == ANY_VERSION or versions.admits(package.split(":", 1)[0], spec, version) for spec in ranges.get(package, ()))


def keys_in_ranges(keys: Iterable[str], ranges: Mapping[str, list[str]]) -> list[str]:
    """The ones of *keys* that :func:`in_version_range` admits, read once: a ruleset may hold hundreds of thousands, and
    a key of another package costs one look, however many are asked for."""
    return [key for key in keys if key.rpartition("@")[0] in ranges and in_version_range(key, ranges)] if ranges else []


def dependency_identifier(ecosystem: str, name: str, version: str) -> str:
    """``dep:{ecosystem}:{canonical-name}@{version}`` (see :func:`dependency_key`)."""
    return f"dep:{dependency_key(ecosystem, name, version)}"


#: Identifier prefix → the category name the schema, the UI and the audit use.
#: ONE table (it lived as two identical copies before — the Rule of Three).
_CATEGORY_FOR_PREFIX = {
    "dep": "dependency",
    "injection": "injection",
    "escalation": "escalation",
    "fileaccess": "fileaccess",
    "skill": "skill",
    "ioc": "ioc",
}


def category_for(identifier: str) -> str:
    """The category of a threat identifier from its prefix (``dep:…`` →
    ``dependency``); ``other`` for anything unrecognised."""
    text = str(identifier or "")
    prefix = text.split(":", 1)[0].lower() if ":" in text else ""
    return _CATEGORY_FOR_PREFIX.get(prefix, "other")


def parse_dependency_identifier(identifier: str) -> Optional[tuple[str, str, str]]:
    """``(ecosystem, name, version)`` of a ``dep:`` identifier, else None."""
    if not identifier.startswith("dep:") or "@" not in identifier:
        return None
    try:
        _, ecosystem, rest = identifier.split(":", 2)
        name, version = rest.rsplit("@", 1)
    except ValueError:
        return None
    return (ecosystem, name, version) if ecosystem and name and version else None


def injection_identifier(pattern: str) -> str:
    """``injection:{sha256(pattern)[:24]}``."""
    return f"injection:{stable_hash(pattern, 24)}"


def escalation_identifier(tool_name: str, arg_shape: str) -> str:
    """``escalation:{tool}:{argShape}`` — the human-readable escalation id.

    The shape is kept literal (not hashed) so the id is legible, e.g.
    ``escalation:shell:remote-script-pipe``. The detector emits lowercase
    hyphenated slugs, so both tool and shape are lowercased here — a
    graph rule that differs only in case still matches.
    """
    return f"escalation:{tool_name.strip().lower()}:{arg_shape.strip().lower()}"


#: The ``fileaccess`` category of Blackbox's self-protection: an agent changing, removing or
#: switching off Blackbox, or reading its keys — worded as that, never as "a sensitive file".
SELF_PROTECTION = "blackbox-settings"


def is_self_protection(identifier: str) -> bool:
    """True for a finding of Blackbox's self-protection (``fileaccess:<tool>:blackbox-settings``)."""
    return identifier.startswith("fileaccess:") and identifier.endswith(":" + SELF_PROTECTION)


def fileaccess_identifier(tool_name: str, category: str) -> str:
    """``fileaccess:{tool}:{category}`` — e.g. ``fileaccess:read_file:ssh-private-key``.

    Both parts are kept literal (lowercased) so the id is legible and two nodes
    that touch the same sensitive-path category converge on one threat KA.
    """
    return f"fileaccess:{tool_name.strip().lower()}:{category.strip().lower()}"


def skill_version_identifier(name: str, version: str) -> str:
    """``skill:{name}@{version}`` — the known-bad (graph-matched) skill id."""
    return f"skill:{name.strip().lower()}@{version.strip()}"


def skill_registry_identifier(registry: str, slug: str) -> str:
    """``skill:{registry}:{slug}`` — a bb skill record's id (graph record standard v2): the skill
    as its registry names it, every version (``skill:clawhub:env-cleaner``)."""
    return f"skill:{registry.strip().lower()}:{slug.strip().lower()}"


def skill_content_sha256(text: str) -> str:
    """The canonical content hash of a skill, the bb ``contentSha256`` key: sha256 of its main
    file's text (UTF-8) with a leading byte-order mark dropped and every line ending written
    ``\\n``. The publisher hashes the registry's file and the guard hashes the content an install
    carries with this same function, so a renamed or re-uploaded copy of the same skill matches."""
    canonical = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(canonical.encode("utf-8", "surrogatepass")).hexdigest()


def skill_artifact_identifier(artifact_hash: str, danger_shape: str) -> str:
    """``skill:artifact:{sha256}:{shape}`` — a local/unknown skill named by its
    code hash, never its name (Refine R1, KI-159)."""
    return f"skill:artifact:{artifact_hash.strip().lower()}:{danger_shape.strip().lower()}"


def skill_shape_identifier(name: str, danger_shape: str) -> str:
    """``skill:{name}:{dangerShape}`` — a heuristic dangerous-code/permission id."""
    return f"skill:{name.strip().lower()}:{danger_shape.strip()}"
