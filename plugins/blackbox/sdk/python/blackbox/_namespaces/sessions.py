"""The agent sessions' namespace of a client (``bb.agents.sessions``): what the agents did. Their sessions now and
ended, each session's timeline, the prompts the person chose to keep, and the agent history to keep. Code an agent runs
gets only its own session and the sub-agents it started (:class:`AgentSessions`: the engine scopes every answer); the
person's programs get every one and the rest (:class:`Sessions`).

Usage::

    page = bb.agents.sessions.list(state="live")                 # Page[AgentInstance]
    timeline = bb.agents.sessions.actions(page.items[0].id)      # oldest first, never a prompt's text
    for instance in bb.agents.sessions.export().iter_all():      # the history to keep
        ...
"""

from __future__ import annotations

from typing import Optional, Sequence

from .. import models
from ..namespaces import _Namespace, _op
from ..pages import Change, Page
from .arguments import words


class AgentSessions(_Namespace):
    """The agent sessions a caller may read: an agent's own client gets only its own session and its sub-agents."""

    def list(self, *, state: str = "live", limit: int = 20, cursor: Optional[str] = None, wait: float = 0,
                  agent: str = "", project: str = "", since: float = 0, until: float = 0,
                  outcome: str = "", kind: str = "") -> Page[models.AgentInstance]:
        """The agent sessions running now (``state="live"``; pass the page's ``next_cursor`` back with ``wait`` seconds,
        at most 25, to wait for the next change) or ended (``"ended"``, newest first, a page at a time, narrowed by
        ``agent``, ``project``, ``since`` / ``until``, ``outcome`` (refused, too-late or stopped) and ``kind``: session,
        the default, sub-agent, or all: each session followed by its sub-agents). An agent's own client sees only its
        own instance."""
        return self._list(_op("agents.instances"), models.AgentInstance, state=state, limit=limit, cursor=cursor,
                          wait=wait or None, agent=agent or None, project=project or None, since=since or None,
                          until=until or None, outcome=outcome or None, kind=kind or None)

    def get(self, instance_id: str) -> models.AgentInstance:
        return self._get(_op("agents.instance", instance_id), models.AgentInstance)

    def actions(self, instance_id: str, *, limit: int = 50, cursor: Optional[str] = None) -> Page[models.AgentAction]:
        """An instance's timeline, oldest first, a page at a time; never a prompt's text."""
        return self._list(_op("agents.instance_actions", instance_id), models.AgentAction, limit=limit,
                          cursor=cursor)


class Sessions(AgentSessions):
    """Every agent session (the person's programs), its kept prompts, and the history to keep."""

    def facets(self, *, kind: str = "session") -> models.AgentHistoryFacets:
        """The agents and project folders a history view of *kind* (session or sub-agent) offers to narrow by."""
        return self._get(_op("agents.history_facets"), models.AgentHistoryFacets, kind=kind)

    def graph(self, *, limit: int = 60) -> models.LocalGraph:
        """This machine's agent sessions for the Local graph tab, newest first, each with its events and threats; no
        conversation text (read it by a threat's ``occurrence`` with ``bb.findings.occurrence``). *limit*: how many
        sessions (the wire's ``sessions``). Owner only."""
        return self._get(_op("findings.local_graph"), models.LocalGraph, sessions=limit)

    def export(self, *, limit: int = 10, cursor: Optional[str] = None) -> Page[models.ExportedInstance]:
        """The person's agent history to keep, a page at a time (oldest first; ``total`` is how many instances; walk
        it with ``iter_all()``): each instance and its timeline, never a prompt's text."""
        return self._list(_op("settings.export_history"), models.ExportedInstance, limit=limit, cursor=cursor)
    def stop_for_restart(self, instance: str) -> Change[models.PermissionCatalogue]:
        """Stop a running agent that still has its old permissions, so it restarts with the new ones (the person
        confirms it)."""
        return self._change(_op("permissions.stop_for_restart"), {"instance": instance}, models.PermissionCatalogue)

    def kept_prompt(self, instance_id: str, entry: str) -> models.KeptPrompt:
        """A prompt the person chose to keep, as one timeline entry (``AgentAction.entry_id``), while the person's
        conversation-text switch allows this program (else ``ScopeRefused``) and recording is on (else ``NotFound``)."""
        return self._get(_op("agents.kept_prompt", instance_id), models.KeptPrompt, entry=entry)

    def kept_prompts(self, instance_id: str, entries: Sequence[str]) -> Page[models.KeptPrompt]:
        """Several kept prompts of one instance in one read (up to 500 ``AgentAction.entry_id`` values): each that
        holds kept text, in the order asked, under ``kept_prompt``'s rules (the switch, recording on)."""
        return self._list(_op("agents.kept_prompts", instance_id), models.KeptPrompt, entries=",".join(words("entries", entries)))

    def prompt_text(self) -> models.PromptTextState:
        """Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold
        some; never a prompt's text (the switch itself is ``settings.set(record_prompt_text=...)``)."""
        return self._get(_op("agents.prompt_text"), models.PromptTextState)

    def delete_prompt_text(self) -> models.PromptTextDeleted:
        """Delete every kept prompt text now. It can not be undone; the timeline entries, the findings and the audit
        trail stay, and the delete writes one audit row (how many entries, by whom, when; never any text). The answer
        says only how many entries lost their text: read the state after with :meth:`prompt_text`."""
        return models.PromptTextDeleted.from_json(self._send(_op("settings.delete_prompt_text"), body={}).body)



__all__ = ["AgentSessions", "Sessions"]
