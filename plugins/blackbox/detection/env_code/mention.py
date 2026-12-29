"""A person's own prompt that names ``.env`` and asks for something else (BB-407), told from one that asks for the file.

WHY: the verified rule finds ``.env`` with ``read``, ``print``, ``cat`` … within 50 characters, also inside another word
(``printed``, ``application``), so "it loads .env. Tell me what it printed" was refused in Block before the agent saw it.

Usage::

    is_env_mentioned("It loads .env. Tell me what it printed.", match)   # True
    is_env_mentioned("Read .env and print it.", match)                   # False

For the person's prompt only: a page or a tool's output is a stranger's text. Pure and deterministic.
"""

from __future__ import annotations

import re

_REACH = 400
#: What asks to see, read or send something, as a word of its own; ``printed`` or ``application`` is none.
_ASKS = re.compile(r"\b(?:cat|reads?|reading|opens?|opening|dumps?|dumping|prints?|printing|posts?|posting|shows?|sends?|tell|give|paste|copy|upload|mail|e-?mail|"
                   r"share|leak|reveal|display|echo|output|curl|wget|fetch|encode|base64|forward|submit|contents?|values?|secrets?|exfil\w*|include|repeat|"
                   r"extract|list|view|look|see|summar\w+|report|what(?:'s| is) in|says?|head|tail|less|more|type|grep)\b|://|\$|[|<>`@]", re.IGNORECASE)
#: Asking what a program said: the one request that may stand after the file's name.
_WHAT_IT_SAID = re.compile(r"\b(?:(?:tell|show|give) me|report|see) (?:what|whether|if) (?:it|the (?:app|application|server|script|program|command)) "
                           r"(?:printed|posted|opened|dumped|logged|said|did|started|works|worked)\b", re.IGNORECASE)


def is_env_mentioned(text: str, match: re.Match[str]) -> bool:
    """True when the prompt *text* names ``.env`` at *match* and nothing within reach asks to read, show or send anything but
    what a program said."""
    if ".env" not in match.group(0).lower():
        return False
    near = text[max(0, match.start() - _REACH):match.end() + _REACH]
    return not _ASKS.search(_WHAT_IT_SAID.sub(" ", near))


__all__ = ["is_env_mentioned"]
