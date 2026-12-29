"""While this machine is frozen, every AI agent tool call is refused — in every mode, whatever
Network Shield's switch says. The guard asks :func:`findings` on each call (``shields.check``):
one ``lstat`` of the frozen mark (:mod:`.frozen_mark`; read only while it is there), microseconds, no network.

The refusal rides the channel an organisation's orders use: ``matched`` is
``detection.MANAGER_ORDER`` for a freeze the organisation made (or an automatic one under its
rules), ``detection.PERSON_PROTECTED`` for the person's own — both refused in every mode
(``detection.ALWAYS_BLOCKED``). Fail-open on the hot path: a mark that can not be read means "not
frozen" here; the network part of the freeze is the root helper's and does not depend on this.

Usage::

    findings("terminal")     # [] or [Finding(identifier="network:machine-frozen", ...)]
"""

from __future__ import annotations

from ....detection import MANAGER_ORDER, PERSON_PROTECTED, Finding
from . import frozen_mark

FROZEN_ID = "network:machine-frozen"
CATEGORY = "network"
ADVICE = "This computer is frozen; nothing can be done until it is unfrozen. Stop and tell the person."


def findings(tool_name: str) -> list[Finding]:
    """One always-refused finding while frozen, none otherwise."""
    if not frozen_mark.frozen():
        return []
    by, organisation = frozen_mark.holder()
    ordered = by == "organisation" or (by == "auto" and bool(organisation))
    who = f"{organisation} security" if organisation else ("your organisation" if ordered else "its owner")
    return [Finding(identifier=FROZEN_ID, category=CATEGORY, severity="critical",
                    title=f"This computer has been frozen by {who}: AI agents are paused",
                    tool_name=str(tool_name or "")[:64], matched=MANAGER_ORDER if ordered else PERSON_PROTECTED,
                    evidence="machine frozen", confirmed=False, source="custom", advice=ADVICE,
                    fields={"by": by})]
