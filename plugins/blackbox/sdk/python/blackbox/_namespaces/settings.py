"""The protection settings' namespace of a client (``bb.settings``), the owner's. Split out of
:mod:`blackbox.namespaces` by the size alarm; use it through ``bb.settings``, never from here.

Usage::

    now = bb.settings.get()                          # Settings
    change = bb.settings.update(mode="audit")        # Change: lowering protection is held for the person
    if not change.applied:
        change = change.wait(timeout=120)
    bb.settings.delete_prompt_text().deleted         # how many entries lost their kept prompt text
    for instance in bb.settings.export_history().iter_all():   # ExportedInstance: .instance, .actions
        ...
"""

from __future__ import annotations

from typing import Optional, Sequence

from .. import models
from ..namespaces import _Namespace, _op
from ..pages import Change, Page
from .notifications import policy_body


class Settings(_Namespace):
    """The protection settings (sharing consent is not one of them)."""

    def get(self) -> models.Settings:
        return self._get(_op("settings.get"), models.Settings)

    def update(self, *, mode: Optional[str] = None, block_severity: Optional[str] = None,
               notifications: Optional[models.NotificationPolicyChange] = None,
               conversation_text: Optional[str] = None,
               categories: Sequence[models.CategoryChange] = (),
               protected_paths: Optional[Sequence[str]] = None, discover: Optional[bool] = None,
               osv_lookup: Optional[bool] = None, community_sandbox: Optional[bool] = None,
               report_min_severity: Optional[str] = None, auto_attach: Optional[bool] = None,
               record_prompt_text: Optional[bool] = None, history_days: Optional[int] = None) -> Change[models.Settings]:
        """*notifications*: only the policy fields it names change. *conversation_text*: who may read the conversation text Blackbox keeps — "off", "this-dashboard" or "on"
        (24 hours). Each step up waits for the person. *categories*: the detection categories to change, each by its
        key (turning one off, or raising the severity it flags from, waits for the person). *protected_paths*: the
        WHOLE list of protected file paths — it replaces the saved one; dropping any entry waits for the person.
        *discover* / *osv_lookup*: the two lookups (off waits for the person). *community_sandbox* and
        *report_min_severity*: community sharing's own options (never sharing itself, which only the person turns on);
        *report_min_severity* is also the floor heuristic findings are flagged from, so raising it waits for the person.
        *auto_attach*: protect new agents automatically (off waits for the person). *record_prompt_text*: keep the text
        of prompts (on waits for the person). *history_days*: how long the agent history is kept (1-365)."""
        body: dict[str, object] = {"mode": mode, "block_severity": block_severity, "conversation_text": conversation_text,
                                   "discover": discover, "osv_lookup": osv_lookup, "community_sandbox": community_sandbox,
                                   "report_min_severity": report_min_severity, "auto_attach": auto_attach,
                                   "record_prompt_text": record_prompt_text, "history_days": history_days}
        if categories:
            body["categories"] = [{name: value for name, value in (("key", each.key), ("enabled", each.enabled),
                                                                   ("min_severity", each.min_severity))
                                   if value is not None} for each in categories]
        if protected_paths is not None:
            body["protected_paths"] = list(protected_paths)
        if notifications is not None:
            body["notifications"] = policy_body(notifications)
        return self._change(_op("settings.update"), {k: v for k, v in body.items() if v is not None}, models.Settings)

    def delete_prompt_text(self) -> models.PromptTextDeleted:
        """Delete every kept prompt text now. It can not be undone; the timeline entries, the findings and the audit
        trail stay, and the delete writes one audit row (how many entries, by whom, when; never any text). The answer says only how many entries lost their text: read the state after with
        ``agents.prompt_text``."""
        return models.PromptTextDeleted.from_json(self._send(_op("settings.delete_prompt_text"), body={}).body)

    def export_history(self, *, limit: int = 10, cursor: Optional[str] = None) -> Page[models.ExportedInstance]:
        """The person's agent history to keep, a page at a time (oldest first; ``total`` is how many instances; walk
        it with ``iter_all()``): each instance and its timeline, never a prompt's text."""
        return self._list(_op("settings.export_history"), models.ExportedInstance, limit=limit, cursor=cursor)


__all__ = ["Settings"]
