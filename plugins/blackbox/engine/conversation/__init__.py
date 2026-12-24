"""Conversation text through v1 (DEC-290, design §16): the person's switch for who may READ the conversation text
Blackbox already keeps, and (next) the one-occurrence reads it gates.

Usage::

    from plugins.blackbox.engine import conversation
    conversation.serving()     # "off" | "this-dashboard" | "on": the one gate (``setting.serving``)
    conversation.prompt_text_state()   # models.PromptTextState: whether prompt text is kept at all (no text in it)

Importing this registers the ``conversation_text`` section with the settings writer (``kernel.settings
.SECTION_VALIDATORS``) and its privacy judge with the approvals gate (``approvals.SECTION_JUDGES``), as the other
packages that own a section do: a step up waits for the person, in the privacy review's words.
"""

from __future__ import annotations

from ... import approvals
from ...kernel import settings as kernel_settings
from .read import (
    ENTRY,
    MAX_KEPT_PROMPTS,
    OCCURRENCE,
    READ_EVENT,
    Asker,
    Refused,
    finding_conversation,
    kept_prompt,
    kept_prompts,
    page_read,
    prompt_text_state,
    shield_event,
)
from .setting import (
    MAX_HISTORY,
    OFF,
    ON,
    ON_FOR_SECONDS,
    SECTION,
    SERVE,
    STAMP_SECTION,
    THIS_DASHBOARD,
    WORDS,
    allows,
    on_until,
    serving,
    stamp,
    validate,
    validate_stamp,
    weakening,
)

kernel_settings.SECTION_VALIDATORS[SECTION] = validate
kernel_settings.SECTION_VALIDATORS[STAMP_SECTION] = validate_stamp
approvals.SECTION_JUDGES[SECTION] = weakening

__all__ = [
    "ENTRY",
    "MAX_HISTORY",
    "MAX_KEPT_PROMPTS",
    "OCCURRENCE",
    "OFF",
    "ON",
    "ON_FOR_SECONDS",
    "READ_EVENT",
    "SECTION",
    "SERVE",
    "STAMP_SECTION",
    "THIS_DASHBOARD",
    "WORDS",
    "Asker",
    "Refused",
    "allows",
    "finding_conversation",
    "kept_prompt",
    "kept_prompts",
    "on_until",
    "page_read",
    "prompt_text_state",
    "serving",
    "shield_event",
    "stamp",
    "validate",
    "validate_stamp",
    "weakening",
]
