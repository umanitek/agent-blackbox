"""The permission asks' namespace of a client (``bb.permissions.asks``): an agent asking the person for a permission
it does not have, and the person's answers. An agent's client lists its own asks and asks (:class:`AgentAsks`); the
person's programs answer them and see the ones held back (:class:`Asks`).

Usage::

    ask = bb.permissions.asks.request("network", what="api.example.com", reason="fetch the docs")   # an agent
    change = bb.permissions.asks.answer(ask.id, "agent")         # the person's allow: it waits for them
    if not change.applied:
        change = change.wait(timeout=120)
"""

from __future__ import annotations

from .. import models
from ..namespaces import _Namespace, _op
from ..pages import Change, Page


class AgentAsks(_Namespace):
    """An agent's own asks: listing them, and asking."""

    def list(self) -> Page[models.Ask]:
        return self._list(_op("permissions.requests"), models.Ask)

    def request(self, capability: str, *, what: str = "", reason: str = "") -> models.Ask:
        """Ask the person for a permission this agent does not have."""
        answer = self._send(_op("permissions.request"), body={"capability": capability, "what": what, "reason": reason})
        return models.Ask.from_json(answer.body)


class Asks(AgentAsks):
    """Every agent's asks: answering them, and the ones held back."""

    def answer(self, ask_id: str, answer: str, *, project: bool = False) -> Change[models.Ask]:
        """Answer an agent's ask with one of its ``answers``: ``once``, ``agent`` (this agent type), ``all`` (every
        agent) or ``deny`` (``always`` still answers, as an older client's). *project*: keep an ``agent`` or ``all``
        allow to the ask's ``project_choice``. Every allow waits for the person; deny applies at once."""
        return self._change(_op("permissions.answer", ask_id), {"answer": answer, "project": project}, models.Ask)

    def held_back(self) -> Page[models.AskHeldBack]:
        """The permissions Blackbox stopped asking an agent about after several denials (one line each)."""
        return self._list(_op("permissions.held_back"), models.AskHeldBack)



__all__ = ["AgentAsks", "Asks"]
