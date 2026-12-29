"""A call a check could not read has NOT been checked: it is refused before it runs (LES-PENDING-d0a9dd).

Each check runs isolated, so one that fails costs only its own findings (KI-489). That alone would make a call look
clean when a check never finished, so the command reader and the checks :func:`note` what they could not read, and
:func:`refusing_unread` turns a note into a finding:

* :data:`MATCHED` — the shared reader, or a check that refuses in every mode, could not read the call: refused in
  every mode (``detection.ALWAYS_BLOCKED``);
* :data:`PARTLY` — another check of the call's own text could not: refused in Block mode, flagged in Audit.

**Fail-open stays.** A check that fails on a plain call as well is broken Blackbox (or a rule store that is down), not
an unreadable call: the call is not held for it, the failure is logged and handed to *broken* so the person is told,
and the agent keeps working. A check that asks the rule store is asked about a plain install and a plain address
(:data:`PLAIN_LOOKUP`), so a store that is down is told apart from a text that can not be read.

Usage::

    refusing_unread("terminal", lambda: run_call_check("detect_keychain_access", detect_keychain_access, tool, args))
"""

from __future__ import annotations

import contextvars
import functools
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Hashable, Iterable, Optional, TypeVar

from ..finding import Finding
from ...kernel import threat_ids

logger = logging.getLogger(__name__)
Answer = TypeVar("Answer")

MATCHED, PARTLY = "unread-call", "partly-unread-call"
TITLE = "Blackbox could not read this action in full, so it was not checked"
ADVICE = "Write the command more simply (no unusual escapes or nesting), or split it into smaller steps, and try again."
#: What any working reader reads: inline code with a literal, so the decoders run too.
PLAIN_COMMAND = "python3 -c 'print(\"a b\")'"
#: What a working check that asks the rule store answers: an ordinary install and an ordinary address.
PLAIN_LOOKUP = "pip install requests==2.31.0 && curl -s https://example.com/"


@dataclass
class _Noted:
    """One judgement under way: what stopped (label -> refused in every mode), what raised (label -> the error, its
    plain question, refused in every mode), and what its readers keep (:func:`kept`)."""

    unread: dict[str, bool] = field(default_factory=dict)
    raised: dict[str, tuple[BaseException, Callable[[], Any], bool]] = field(default_factory=dict)
    kept: dict[Any, Any] = field(default_factory=dict)


_NOTED: contextvars.ContextVar[Optional[_Noted]] = contextvars.ContextVar("blackbox_unread", default=None)


def kept() -> dict[Any, Any]:
    """What a reader worked out in this judgement, to answer the next check without working it out again; outside a
    judgement an empty one each time."""
    noted = _NOTED.get()
    return {} if noted is None else noted.kept


def once_a_judgement(also: Callable[[], Hashable] = lambda: None) -> Callable[[Callable[..., Answer]], Callable[..., Answer]]:
    """A decorator: the function is worked out once per set of arguments in one judgement (:func:`kept`); outside a
    judgement, every time. *also*: what its answer depends on beside its arguments (the place set being judged). For a
    function that otherwise reads only what one judgement holds still. An error is not kept: the next check meets it too.

    WHY: every check reads the command and each script it runs again, once per place set. A script that starts a few
    others asked the same questions tens of thousands of times, and was refused as not checked in time (BB-259).

    Usage::

        @once_a_judgement(guard_places.scope)
        def line_changes_a_place(line: str, folder: str) -> tuple[bool, str]: ...
    """
    def decorated(reader: Callable[..., Answer]) -> Callable[..., Answer]:
        @functools.wraps(reader)
        def once(*asked: Hashable) -> Answer:
            answers, question = kept().setdefault(reader, {}), (also(), asked)
            if question not in answers:
                answers[question] = reader(*asked)
            return answers[question]

        return once

    return decorated


def note(label: str, exc: BaseException, plain: Callable[[], Any], *, every_mode: bool) -> None:
    """Say that *label* raised *exc* on this call: the call is held for it unless *plain* — the same reader on a plain
    call — raises too, asked once the judgement is over. Only the exception's class is logged: its text may quote
    the call."""
    logger.warning("blackbox: %s raised %s; its findings are missing for this call", label, type(exc).__name__)
    noted = _NOTED.get()
    if noted is not None:
        noted.raised[label] = (exc, plain, every_mode or (label in noted.raised and noted.raised[label][2]))


def cut_short(label: str, why: str, *, every_mode: bool) -> None:
    """Say that *label* stopped before the end of this call (*why*: which limit): the call is held for it."""
    noted = _NOTED.get()
    if noted is not None:
        logger.warning("blackbox: %s did not read this call to its end (%s)", label, why)
        noted.unread[label] = noted.unread.get(label, False) or every_mode


def run_call_check(label: str, check: Callable[[str, Any], Iterable[Finding]], tool_name: str, args: Any,
                   *, every_mode: bool = False, plain: str = PLAIN_COMMAND) -> list[Finding]:
    """*check*'s findings for the call; none, and a :func:`note`, when it raises. *every_mode*: what it finds is
    refused in every mode, so is a call it could not read. *plain*: the plain command that tells whether it works."""
    try:
        return list(check(tool_name, args))
    except Exception as exc:   # health: allow BLE001 -- the isolation boundary: one check never ends the others
        note(f"detector {label}", exc, lambda: list(check("terminal", {"command": plain})), every_mode=every_mode)
        return []


def unread_finding(tool_name: str, labels: Iterable[str], *, every_mode: bool) -> Finding:
    """The finding that refuses a call *labels* could not read (in every mode, or in Block mode)."""
    matched, tool = MATCHED if every_mode else PARTLY, (tool_name or "").strip().lower()[:120]
    return Finding(identifier=threat_ids.fileaccess_identifier(tool, matched), category="escalation", severity="critical",
                   title=TITLE, advice=ADVICE, tool_name=tool, matched=matched,
                   evidence="not read by: " + ", ".join(sorted(labels)), confirmed=False, source="custom", fields={})


def refusing_unread(tool_name: str, judge: Callable[[], list[Finding]],
                    broken: Optional[Callable[[str, BaseException], None]] = None) -> list[Finding]:
    """*judge*'s findings, and one more when something noted the call as unread while it ran. *broken* is told each
    check that does not work at all, with the error it raised (its class and where)."""
    noted = _Noted()
    token = _NOTED.set(noted)
    try:
        findings = judge()
    finally:
        _NOTED.reset(token)
    for label, (_exc, plain, every_mode) in noted.raised.items():
        # WHY only now: asked where it raised, deep inside the reading of a deeply nested call, a plain question ran out
        # of the same stack, and a check that works was reported broken.
        try:
            plain()
        except Exception as error:   # health: allow BLE001 -- the documented fail-open: Blackbox is broken for every call
            logger.warning("blackbox: %s fails on a plain call too (%s); fail-open", label, type(error).__name__)
            if broken is not None:
                broken(label, error)
            continue
        noted.unread[label] = noted.unread.get(label, False) or every_mode
    return [*findings, unread_finding(tool_name, noted.unread, every_mode=any(noted.unread.values()))] if noted.unread else findings


__all__ = ["ADVICE", "MATCHED", "PARTLY", "PLAIN_COMMAND", "PLAIN_LOOKUP", "TITLE", "cut_short", "kept", "note", "once_a_judgement", "refusing_unread",
           "run_call_check", "unread_finding"]
