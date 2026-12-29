"""The engine SDK's conversation screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/conversation_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping

from .._record import _Record


@dataclass(frozen=True)
class ConversationTurn(_Record):
    """One turn of the conversation around a finding."""

    role: Literal["user", "assistant", "system", "tool"] | str = 'user'
    text: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class KeptPrompt(_Record):
    """A prompt the person chose to keep (``agent_activity.record_prompt_text``), as one entry of an agent instance's timeline: which instance and entry (``AgentAction.entry_id``), when, and its text (secrets removed when kept)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"instance", "entry"})

    instance: str = ""
    entry: str = ""
    at: float = 0.0
    text: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PromptTextState(_Record):
    """Whether the text of the person's prompts is kept (``agent_hooks.prompt_text.status``): ``recording`` (their switch, ``agent_activity.record_prompt_text``), ``days`` (how long history, and so kept text, is kept), ``stored`` (timeline entries that hold text now), ``since`` (when the switch last changed; 0 = never) and the state in one plain ``statement``. Never a prompt's text."""

    recording: bool = False
    days: int = 0
    stored: int = 0
    since: float = 0.0
    statement: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class WatchSuggestion(_Record):
    """A watch rule pre-filled from one stored finding (``watch``: a host or a package to watch before blocking): ``suggested`` False when the finding names neither, or is a watch rule's own finding; else its ``kind`` ("host" or "package"), the normalised ``value`` and a ``note`` naming the finding."""

    suggested: bool = False
    kind: str = ''
    value: str = ''
    note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ConversationTurn", "KeptPrompt", "PromptTextState", "WatchSuggestion"]
