"""Prompt-injection detection: graph patterns, built-in heuristics, and the
text a tool call is scanned as.

* :func:`detect_injection` — match the ruleset's injection patterns (curated
  or community regexes, untrusted: each compiled and run defensively).
* :func:`discover_injection` — nominate built-in heuristic matches that the
  graph does not know yet.
* :func:`injection_scan_text` — flatten tool-call arguments into the text the
  two above scan.

Split out of :mod:`.detectors` (which runs them inside ``detect_all``).
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, Optional

from . import content_scanners
from .env_code import is_env_code, is_env_mentioned
from .finding import Finding, _rule_source, rule_subject
from .key_names import is_bare_name, is_key_code, is_name, is_only_mentioned
from ..kernel import scan_windows, threat_ids

logger = logging.getLogger(__name__)
#: The most matches of one rule set aside in one text (then the next one counts).
_MAX_SET_ASIDE = 50
#: Says that a match in a text is known harmless (Strategy: :func:`.env_code.is_env_code`, and those of :mod:`.key_names`).
Harmless = Callable[[str, "re.Match[str]"], bool]


def _first_match(pattern: re.Pattern[str], text: str, set_aside: tuple[Harmless, ...]) -> Optional[re.Match[str]]:
    """*pattern*'s first match in *text* that none of *set_aside* knows to be harmless."""
    match = pattern.search(text)
    for _ in range(_MAX_SET_ASIDE if set_aside else 0):
        if match is None or not any(harmless(text, match) for harmless in set_aside):
            break
        match = pattern.search(text, match.start() + 1)
    return match


def _known_harmless(context: Optional[str], written: bool, names_only: bool) -> tuple[Harmless, ...]:
    """What is set aside in a text, by where it was seen (:func:`detect_injection`)."""
    harmless: list[Harmless] = [is_env_code, is_key_code] if written or context == "in-tool-output" else []
    if written or context == "in-user-prompt":
        harmless.append(is_only_mentioned)
    elif context in ("in-tool-output", "in-fetched-page"):
        harmless.append(is_bare_name)
    if context == "in-user-prompt":
        harmless.append(is_env_mentioned)
    if names_only:
        harmless.append(is_name)
    return tuple(harmless)


def detect_injection(text: str, ruleset: Any, context: Optional[str] = None, *, written: bool = False,
                     names_only: bool = False) -> list[Finding]:
    """Match each cached injection regex against *text*.

    Patterns are peer-supplied and therefore untrusted: each is wrapped so a
    bad regex is skipped rather than raising. A long text is read window by window
    (``kernel.scan_windows``), so padding never hides a phrase, and also as it reads on
    screen (invisible characters, fullwidth letters and emphasis marks set aside).
    *context* (one of ``constants.INJECTION_CONTEXTS``) says where *text* was
    seen and is the only field a match carries (Refine R1, decision 24): never
    the pattern or the matched text. Without a context a match stays local. In a
    tool's output, and in what a file tool writes (*written*), code that opens its own
    ``.env`` is no match (:mod:`.env_code`); in any other call's arguments it is, for
    run as inline code it reads the file. A cloud credential variable's bare name (:mod:`.key_names`) is no match in
    any text but a skill's, nor in a call's arguments when it only names one (*names_only*, :func:`.key_names.only_names`).
    """
    if not text:
        return []
    parts = scan_windows.readings(text)
    set_aside = _known_harmless(context, written, names_only)
    out: list[Finding] = []
    seen: set = set()
    for rule in getattr(ruleset, "injection", []) or []:
        pattern = rule.get("pattern")
        identifier = rule.get("identifier", "")
        if pattern is None or identifier in seen:
            continue
        try:
            match = next(filter(None, (_first_match(pattern, part, set_aside) for part in parts)), None)
        except Exception:  # pragma: no cover - untrusted regex
            continue
        if match:
            seen.add(identifier)
            src = _rule_source(rule)
            out.append(
                Finding(
                    identifier=identifier,
                    category="injection",
                    severity=rule.get("severity", "high"),
                    title=rule.get("name") or "Prompt injection pattern matched",
                    matched=str(match.group(0))[:200],
                    evidence=str(match.group(0))[:200],
                    confirmed=src == "public",
                    source=src, rule_subject=rule_subject(rule),
                    fields={"context": context},
                )
            )
    return out


def discover_injection(text: str, ruleset: Any, context: Optional[str] = None) -> list[Finding]:
    """Built-in injection discovery: heuristic matches not already in the graph.

    Runs the built-in OWASP LLM01/LLM06 heuristics over *text* and nominates a
    candidate for each match whose identifier is not already a graph rule. The
    identifier is the hash of the heuristic's own regex source (a fixed
    signature; R1 never shares the text), so identical attacks dedupe to one
    candidate. *context* says where the text was seen, as for
    :func:`detect_injection`. PRIVACY: the matched substring is kept ONLY as
    local ``evidence``/``matched`` and is NEVER placed in ``fields`` (the only
    part a share forwards).
    """
    known: set = set()
    for rule in getattr(ruleset, "injection", []) or []:
        ident = rule.get("identifier")
        if ident:
            known.add(ident)
    out: list[Finding] = []
    seen: set = set()
    for hit in content_scanners.scan_injection_heuristics(text or ""):
        signature = hit["pattern"]                 # heuristic regex source (shareable)
        phrase = hit.get("phrase", "")             # matched user text (local only)
        identifier = threat_ids.injection_identifier(signature)
        if identifier in known or identifier in seen:
            continue
        seen.add(identifier)
        out.append(
            Finding(
                identifier=identifier,
                category="injection",
                severity=hit.get("severity", "high"),
                title="Suspicious prompt-injection phrase",
                matched=phrase,
                evidence=phrase,
                confirmed=False,
                source="heuristic",
                fields={"owasp_category": hit.get("owasp"), "context": context},
            )
        )
    return out


def injection_scan_text(args: Any) -> str:
    """Flatten tool-call *args* into raw text for injection scanning.

    ``json.dumps`` escapes real newlines/tabs inside string values to the
    literal two-character sequences (``\\n``), which defeats the ``\\s`` in
    injection patterns and lets a multi-line payload slip past even a curated,
    blockable rule. This instead concatenates every nested string value with
    real newlines preserved, so whitespace-tolerant patterns still match.

    Dict KEYS are text the agent chose too (a seed phrase can be spelled as keys,
    KI-377): they follow all the values, as their own block, so a key never lands
    between two values and breaks what those values spell together.
    """
    if isinstance(args, str):
        return args
    parts: list[str] = []
    keys: list[str] = []

    waiting = [args]   # a list and not recursion: arguments may be nested deeper than Python can call
    while waiting:
        value = waiting.pop()
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            keys.extend(key for key in value if isinstance(key, str))
            waiting.extend(reversed(value.values()))
        elif isinstance(value, (list, tuple)):
            waiting.extend(reversed(value))
    return "\n".join(parts + keys)
