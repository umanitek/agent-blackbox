"""``agents()``: every agent target Blackbox can attach to — what ``/api/attach-targets`` lists and what the engine's
``agents.list`` reads (moved here from the dashboard handler for the engine SDK, I1, with no behaviour change).

Usage::

    for row in attach.agents():
        row["kind"], row["target"], row["protected"], row["available"], row.get("disabled_reason")

A Hermes and an OpenClaw row are always there: a kind found nowhere gets one row saying why it is not available.
An agent the person switched off stays listed (``include_declined``), so it can be switched back on. Fail-open:
a discovery that breaks lists each kind as not found.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

#: The kinds always listed, and why each is not available when it is not found.
SUPPORTED = {
    "hermes": "Hermes was not detected on this machine.",
    "openclaw": "OpenClaw was not detected on this machine. Start OpenClaw once so its openclaw.json workspace can be discovered.",
}


def agents() -> list[dict[str, Any]]:
    """The attach targets, as the module doc says."""
    from .. import attach   # the package entry, read at call time (tests replace its functions)

    targets: list[dict[str, Any]] = []
    returned: set[str] = set()

    def add_rows(kind: str, rows: Any) -> None:
        if not isinstance(rows, list):
            return
        saw_row = False
        for row in rows:
            if not isinstance(row, dict):
                continue
            saw_row = True
            row["protected"] = attach.is_protected(row)
            row["available"] = bool(row.get("target")) and not row.get("error")
            if not row["available"]:
                row["disabled_reason"] = str(row.get("error") or SUPPORTED[kind])
            targets.append(row)
        if saw_row:
            returned.add(kind)

    try:
        # include_declined: an agent the operator switched off stays listed (unticked) so it can be switched back on.
        add_rows("hermes", attach.attach_all(openclaw=False, dry_run=True, include_declined=True).get("hermes", []))
        add_rows("openclaw", attach.attach_all(hermes=False, dry_run=True, include_declined=True).get("openclaw", []))
    except Exception as exc:  # pragma: no cover - fail open  # health: allow BLE001 -- moved as is from the dashboard handler: discovery never breaks the listing
        logger.debug("blackbox: attach target discovery failed: %s", exc)
    for kind, reason in SUPPORTED.items():
        if kind not in returned:
            targets.append({"kind": kind, "target": "", "protected": False, "available": False, "disabled_reason": reason})
    return targets


__all__ = ["SUPPORTED", "agents"]
