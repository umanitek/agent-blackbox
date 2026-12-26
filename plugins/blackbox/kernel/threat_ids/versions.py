"""Version ranges an install names, and whether a listed version is one the range could install.

``npm install easy-day-js@~1.11.21`` installs 1.11.21 or a later 1.11 release. The graph lists
the bad release (``dep:npm:easy-day-js@1.11.21``), but a lookup by key asked only for
``@~1.11.21`` and ``@*``, so the install passed in Block while ``@1.11.21`` was refused
(FIX-0568). The install is judged by every listed version its range admits.

npm's semver range grammar (``node-semver``): comparators ``=`` ``>`` ``>=`` ``<`` ``<=``, ``~``
(patch updates), ``^`` (updates that keep the left-most non-zero part), x-ranges (``1.x``,
``1.2.*``, a partial ``1.2``), hyphen ranges (``1.2.3 - 2.3``), a space-separated set (all must
hold) and ``||`` (any set). Pre-release tags are compared as lower than their release and are
not excluded (the protective reading: a range never hides a listed pre-release). A dist-tag
(``latest``) is not a range: what it installs is not known here.

Usage::

    is_range("npm", "~1.11.21")                  # True
    admits("npm", "~1.11.21", "1.11.21")         # True
    admits("npm", "^1.2.3", "2.0.0")             # False
    canonical("npm", "=v1.2.3+build.5")          # "1.2.3", the release npm installs
"""

from __future__ import annotations

import re
from typing import Optional

from ..whole_numbers import plain_digits, whole_number

#: The ecosystems whose ranges are judged here; every other one is matched by exact version.
RANGE_ECOSYSTEMS = frozenset({"npm"})
_EXACT = re.compile(r"=?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
#: One version as npm reads it in a spec (node-semver's loose parse): ``=``, ``v`` and spaces before it, leading zeros,
#: a pre-release with or without its hyphen (``3.3.67.1`` is 3.3.6-7.1 to npm), and build metadata after a ``+``.
_LOOSE = re.compile(r"[v=\s]*+([0-9]++)\.([0-9]++)\.([0-9]++(?!\.)|[0-9]+(?=[0-9]\.))(?:-?([0-9A-Za-z-][0-9A-Za-z.-]*+))?(?:\+[0-9A-Za-z.-]++)?\s*+")
_PART = r"(?:\d+|[xX*])"
_PARTIAL = re.compile(rf"v?(?P<major>{_PART})(?:\.(?P<minor>{_PART})(?:\.(?P<patch>{_PART})(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?)?)?")
#: Possessive, and never started inside a run of spaces: a version never starts with one, so giving them back finds
#: nothing, and a start one space later fails as the one before it did; tried from each, a run was read again each time.
_COMPARATOR = re.compile(r"(?<!\s)\s*+(?P<op><=|>=|<|>|=|~|\^)?\s*+(?P<version>[^\s<>=~^]\S*+)")
#: (release, pre-release): a release sorts above its pre-releases; "" = a release.
Version = tuple[tuple[int, int, int], str]
#: The largest number one part of a version is read as. A longer one IS this number: it sorts above every
#: part a listed version can have (npm refuses a part past 2^53), so a range that names one still admits
#: every listed version under it — the protective reading, never "no range here".
MAX_PART = 10**18
_INF = (MAX_PART + 1, 0, 0)


def _number(digits: str) -> int:
    return whole_number(digits, MAX_PART) or 0


def _key(release: tuple[int, int, int], pre: str = "") -> tuple:
    """*release* and *pre* as a sort key. A pre-release part is a number or a word, and a number sorts
    below every word (semver §11): each is paired with which it is, so any two can be compared."""
    parts = tuple((0, _number(p), "") if p.isdecimal() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return (release, 0 if pre else 1, parts)


def parse(version: str) -> Optional[Version]:
    """An exact version (``1.11.21``, ``v1.2.3-beta.1``), or None."""
    text = version.strip()
    if not _EXACT.fullmatch(text):
        return None
    match = _PARTIAL.fullmatch(text.lstrip("="))
    return ((_number(match["major"]), _number(match["minor"]), _number(match["patch"])), match["pre"] or "")


def canonical(ecosystem: str, version: str) -> str:
    """The release *version* names as the npm registry knows it: ``=v1.02.3+b1`` is ``1.2.3``. Build metadata never
    names another release (semver §10), so a key made with it misses the listed version. *version* as given for a range,
    a tag, and every other ecosystem (a PyPI ``+local`` part and Go's ``+incompatible`` do name another one)."""
    match = _LOOSE.fullmatch(version) if ecosystem.strip().lower() == "npm" else None
    if match is None:
        return version
    release = ".".join(plain_digits(part) or "0" for part in match.group(1, 2, 3))
    pre = ".".join((plain_digits(part) or "0") if part.isdecimal() else part for part in (match[4] or "").split("."))
    return f"{release}-{pre}" if pre else release


def _parts(text: str) -> Optional[tuple[list[int], str]]:
    match = _PARTIAL.fullmatch(text.strip().lstrip("="))
    if match is None:
        return None
    parts = []
    for name in ("major", "minor", "patch"):
        if match[name] is None or match[name] in "xX*":
            break
        parts.append(_number(match[name]))
    return parts, match["pre"] or ""


def _comparator(op: str, text: str) -> Optional[list[tuple[tuple, bool, tuple, bool]]]:
    """One comparator as intervals ``(low, low inclusive, high, high inclusive)``."""
    parsed = _parts(text)
    if parsed is None:
        return None
    parts, pre = parsed
    full = tuple(parts + [0] * (3 - len(parts)))
    low = _key(full, pre)
    top = _key(_INF)

    def bump(index: int) -> tuple:
        raised = list(full[:index + 1])
        raised[index] += 1
        return _key(tuple(raised + [0] * (2 - index)))
    if op in ("", "=") and len(parts) == 3:
        return [(low, True, low, True)]
    if op in ("", "="):
        return [(low, True, bump(len(parts) - 1) if parts else top, False)]
    if op == "~":
        return [(low, True, bump(1) if len(parts) >= 2 else bump(0) if parts else top, False)]
    if op == "^":
        first = next((i for i, part in enumerate(full[:len(parts)]) if part), None)
        cut = first if first is not None else max(len(parts) - 1, 0)
        return [(low, True, bump(cut) if parts else top, False)]
    if op == ">=":
        return [(low, True, top, False)]
    if op == ">":
        return [(low if len(parts) == 3 else bump(len(parts) - 1), len(parts) != 3, top, False)] if parts else []
    if op == "<":
        return [(_key((0, 0, 0), "0"), True, low, False)]
    if op == "<=":
        return [(_key((0, 0, 0), "0"), True, low if len(parts) == 3 else bump(len(parts) - 1), len(parts) == 3)]
    return None


def _set(text: str) -> Optional[list[tuple[tuple, bool, tuple, bool]]]:
    """One space-separated set (or a hyphen range) as the ONE interval all its comparators share."""
    hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", text.strip())
    pieces = [(">=", hyphen[1]), ("<=", hyphen[2])] if hyphen else [
        (m["op"] or "", m["version"]) for m in _COMPARATOR.finditer(text.strip())]
    low, low_in, high, high_in = _key((0, 0, 0), "0"), True, _key(_INF), False
    for op, version in pieces or [("", "*")]:
        intervals = _comparator(op, version)
        if intervals is None:
            return None
        if not intervals:
            return []
        c_low, c_low_in, c_high, c_high_in = intervals[0]
        low, above = max((low, not low_in), (c_low, not c_low_in))   # the higher bound; exclusive wins a tie
        low_in = not above
        high, high_in = min((high, high_in), (c_high, c_high_in))     # the lower bound; exclusive wins a tie
    return [(low, low_in, high, high_in)]


def _intervals(spec: str) -> Optional[list[tuple[tuple, bool, tuple, bool]]]:
    intervals = []
    for part in spec.split("||"):
        one = _set(part)
        if one is None:
            return None
        intervals += one
    return intervals


def is_range(ecosystem: str, spec: str) -> bool:
    """Whether *spec* is a version range (not one exact version, not a dist-tag) in *ecosystem*."""
    text = spec.strip()
    if ecosystem.strip().lower() not in RANGE_ECOSYSTEMS or not text or text == "*" or parse(text) is not None:
        return False
    return _intervals(text) is not None


def admits(ecosystem: str, spec: str, version: str) -> bool:
    """Whether range *spec* could install the exact *version* (False when either can not be read)."""
    if not is_range(ecosystem, spec):
        return False
    exact = parse(version)
    intervals = _intervals(spec.strip())
    if exact is None or intervals is None:
        return False
    at = _key(*exact)
    return any((low < at or (low_in and low == at)) and (at < high or (high_in and at == high))
               for low, low_in, high, high_in in intervals)


__all__ = ["RANGE_ECOSYSTEMS", "admits", "canonical", "is_range", "parse"]
