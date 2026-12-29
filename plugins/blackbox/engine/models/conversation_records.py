"""The public records of conversation text through v1 (DEC-290, design §16.6): served only to the owner, only while
the person's switch allows it (``engine.conversation.serving``), one occurrence at a time, every read audited first.

* ``ConversationTurn`` — one turn around a finding: who spoke (user, assistant, system, tool) and the text, known
  secrets removed (kept bounded by the audit log: at most 3,000 characters a turn).
* ``FindingConversation`` — one finding occurrence, and (asked for, and allowed) its conversation and the tool input.

Standard library only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .records import Finding, one_of


@dataclass(frozen=True)
class ConversationTurn:
    """One turn of the conversation around a finding."""

    role: str = one_of("user", "assistant", "system", "tool", default="user")
    text: str = ""


@dataclass(frozen=True)
class FindingConversation:
    """One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are
    filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and
    ``truncated`` that the kept text was cut short when it was recorded."""

    finding: Finding = field(default_factory=lambda: Finding(id="", category="", severity="info"))
    included: bool = False
    conversation: tuple[ConversationTurn, ...] = ()
    tool_input: str = ""
    tool_result: str = ""
    truncated: bool = False


@dataclass(frozen=True)
class WatchSuggestion:
    """A watch rule pre-filled from one stored finding (``watch``: a host or a package to watch before blocking):
    ``suggested`` False when the finding names neither, or is a watch rule's own finding; else its ``kind`` ("host" or
    "package"), the normalised ``value`` and a ``note`` naming the finding."""

    suggested: bool = False
    kind: str = ""
    value: str = ""
    note: str = ""


@dataclass(frozen=True)
class KeptPrompt:
    """A prompt the person chose to keep (``agent_activity.record_prompt_text``), as one entry of an agent instance's
    timeline: which instance and entry (``AgentAction.entry_id``), when, and its text (secrets removed when kept)."""

    instance: str
    entry: str
    at: float = 0.0
    text: str = ""


@dataclass(frozen=True)
class PromptTextState:
    """Whether the text of the person's prompts is kept (``agent_hooks.prompt_text.status``): ``recording`` (their
    switch, ``agent_activity.record_prompt_text``), ``days`` (how long history, and so kept text, is kept), ``stored``
    (timeline entries that hold text now), ``since`` (when the switch last changed; 0 = never) and the state in one
    plain ``statement``. Never a prompt's text."""

    recording: bool = False
    days: int = 0
    stored: int = 0
    since: float = 0.0
    statement: str = ""


__all__ = ["ConversationTurn", "FindingConversation", "KeptPrompt", "PromptTextState"]
