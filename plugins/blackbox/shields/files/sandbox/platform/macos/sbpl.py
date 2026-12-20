"""Seatbelt profile language (SBPL) text primitives: a quoted path, and a glob or a folder name as a
Seatbelt regex, and a refusal's kind named in the log (:func:`tagged`). Pure; shared by the profile (:mod:`.profile`) and its internet-limit lines
(:mod:`.egress_profile`).

Usage::

    quote('/Users/a "b"')          # '"/Users/a \\"b\\""'
    glob_regex("/dir/*.pem")       # '#"^/dir/[^/]*\\.pem$"'
"""

from __future__ import annotations

import re


def quote(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def glob_body(glob: str) -> str:
    """*glob* as the body of a Seatbelt regex: ``*`` and ``?`` never cross a ``/``, quotes escaped."""
    body = "".join("[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char) for char in glob)
    return body.replace('"', '\\"')


def glob_regex(glob: str) -> str:
    """``/dir/*.pem`` (or ``/plugins/*/blackbox-addon.json``: a wildcard in any part) as a Seatbelt regex."""
    return "#\"^" + glob_body(glob) + "$\""


def name_regex(name: str) -> str:
    """A folder name pattern (``*.photoslibrary``) as a Seatbelt regex matching that folder ANYWHERE
    and everything inside it (one whole path part)."""
    return "#\"/" + glob_body(name) + "(/|$)\""


#: What starts the kind every Blackbox refusal names in the system log: Seatbelt appends a rule's
#: ``(with message …)`` to its ``Sandbox: <program>(<pid>) deny(1) <operation> <target>`` line, so the
#: helper tells this sandbox's refusals from Apple's own sandboxed services (which write the same
#: line) and names what was refused (N8; probed on macOS 27.2.1: one line below the deny).
REFUSAL_TAG = "blackbox:"


def tagged(rules: list[str], kind: str) -> list[str]:
    """*rules* with every ``deny`` naming *kind* in the log (``blackbox:<kind>``). A rule that already
    says how it is reported (``(with no-report)``: the canary every hook call probes) is left as is."""
    return [rule[:-1] + f' (with message "{REFUSAL_TAG}{kind}"))' if rule.startswith("(deny") and "(with " not in rule else rule
            for rule in rules]


__all__ = ["REFUSAL_TAG", "glob_body", "glob_regex", "name_regex", "quote", "tagged"]
