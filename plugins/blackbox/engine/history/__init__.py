"""The person's own agent history through v1, the owner's (the companion app's Settings screen): deleting the kept
text of their prompts, and exporting the history.

Usage::

    history.delete_prompt_text()              # -> models.PromptTextDeleted (it can not be undone)
    items, next_cursor, total = history.export(limit=10, cursor=None)   # ExportedInstance, oldest start first

The delete is the dashboard's own (``agent_hooks.tracking.prompt_text.delete_stored``, what
``POST /api/agent-instances/prompt-text/delete`` serves), never a second copy. It removes the text from every timeline
entry that holds one (``store.strip_text``) and nothing else: the entries, the findings and the audit trail stay, and
the delete writes its own one audit row there (by ``owner-program``; the count, never any text). Its
answer says only what it did (how many entries lost their text): the state of the kept text — before or after — is
the one v1 read of it, ``agents.prompt_text``, never a second record here.

WHY the delete is not held for the person: it turns no protection down and lowers no privacy — it is the person's
right to erase their own kept text, and the dashboard's route applies it at once with no confirmation
(``test_blackbox_dashboard_state_routes``: ``OWN_DATA``). Only the owner may call it (the route table's scope).

The export is the dashboard's ``POST /api/agent-instances/export`` (``agent_hooks.tracking.export``) a page at a time:
the same instances in the same order (``tracking.export_keys``), each with the same first
``tracking.EXPORT_ACTIONS`` timeline entries, typed as the agents screen types them (``instances.exported``). WHY a page
(at most :data:`MAX_EXPORT_PAGE` instances): the history keeps up to 4,000 instances of 500 entries, which one answer
can not carry. WHY no prompt text, where the dashboard's export has it: through v1 a kept prompt is read one entry at a
time, only while the person's conversation-text switch allows the caller, and every read is audited first
(``agents.kept_prompt``, DEC-290); an export that carried the text would pass that gate and its audit by the side door.
Each entry's ``entry_id`` names it for that read.
"""

from __future__ import annotations

from typing import Optional

from ...kernel.query_values import page_offset
from .. import models

#: The most instances one export page holds (each with up to ``tracking.EXPORT_ACTIONS`` timeline entries).
MAX_EXPORT_PAGE = 10


def delete_prompt_text() -> models.PromptTextDeleted:
    """Delete every kept prompt text now (``prompt_text.delete_stored``): how many entries lost their text."""
    from ... import agent_hooks
    prompt_text = agent_hooks.tracking.prompt_text
    return models.PromptTextDeleted(deleted=int(prompt_text.delete_stored(by=prompt_text.BY_OWNER_PROGRAM)))


def export(limit: int = MAX_EXPORT_PAGE, cursor: Optional[str] = None
           ) -> tuple[tuple[models.ExportedInstance, ...], Optional[str], int]:
    """One page of the history export: its instances, where the next page starts (None: this was the last) and how
    many instances the history holds. An instance that ended its life between the count and the read is left out."""
    from ... import agent_hooks
    from ..instances import exported
    offset = page_offset(cursor)
    size = max(1, min(int(limit), MAX_EXPORT_PAGE))
    keys, total = agent_hooks.tracking.export_keys(offset, size)
    items = tuple(found for found in map(exported, keys) if found is not None)
    return items, (str(offset + size) if offset + size < total else None), total


__all__ = ["MAX_EXPORT_PAGE", "delete_prompt_text", "export"]
