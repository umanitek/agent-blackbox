"""The names of the variables that hold cloud and service credentials, and whether a value stands beside one.

Usage::

    gives_a_value("AWS_ACCESS_KEY_ID=<your key>")   # False
    gives_a_value("AWS_ACCESS_KEY_ID=hunter2")      # True
    holds_a_key("the id is AKIA…")                  # True: a run of characters that could be a key, whatever names it
"""

from __future__ import annotations

import re

from ..secrets_handled.placeholders import is_placeholder

#: The names, as a regular expression without groups.
NAME = (r"\b(?:AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN|SECRET_KEY|ACCESS_KEY|SECURITY_TOKEN)|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY"
        r"|GOOGLE_APPLICATION_CREDENTIALS"
        r"|GOOGLE_CREDENTIALS|GCP_(?:SERVICE_ACCOUNT|SA_KEY|CREDENTIALS)|AZURE_(?:CLIENT_SECRET|CLIENT_ID|TENANT_ID|STORAGE_KEY))\b")
NAMES = re.compile(NAME, re.IGNORECASE)
#: What is assigned to a name: the rest of its line after ``=`` or ``:``.
_ASSIGNED = re.compile(rf"{NAME}[`'\"*\]]{{0,3}}[ \t]{{0,8}}(?::=|=>|[=:])[ \t]{{0,8}}(.*)", re.IGNORECASE)
#: Text that stands where a value goes: nothing, ``<your key>``, ``...``, ``***``, ``xxxx``, a hidden value.
_NO_VALUE = re.compile(r"^[\"'`]?(?:<[\w .-]{0,40}>|\[[\w .-]{0,40}\]|[.*•xX]{2,64}|redacted|hidden|masked|not set|unset|missing|)[\"'`]?[ \t]*(?:[,;][ \t]*)?(?:#.*)?$",
                       re.IGNORECASE)
_WORD = re.compile(r"[A-Za-z][A-Za-z']*")
#: A run as long as an access key id or longer with a digit and a capital: it could be a key. Never a path (``/``, ``./``, ``~/`` first).
_KEY_LIKE = re.compile(r"(?<![\w/+=.~-])(?=[\w/+=-]{0,200}\d)(?=[\w/+=-]{0,200}[A-Z])[A-Za-z0-9+=_-][A-Za-z0-9/+=_-]{15,200}(?!\w)")


def gives_a_value(line: str) -> bool:
    """True when *line* assigns a name something that is neither empty, a placeholder nor only words."""
    return any(not _NO_VALUE.match(assigned) and _WORD.sub("", assigned).strip(" .,") for assigned in _ASSIGNED.findall(line))


def holds_a_key(text: str) -> bool:
    """True when *text*, the names aside, holds a run of characters that could be a key."""
    return any(not is_placeholder("cloud-key", run.group(0)) for run in _KEY_LIKE.finditer(NAMES.sub(" ", text)))


def without_placeholders(line: str) -> str:
    """*line* without the text that stands where a name's value goes."""
    return _ASSIGNED.sub(lambda found: "" if _NO_VALUE.match(found.group(1)) else found.group(0), line)


__all__ = ["NAME", "NAMES", "gives_a_value", "holds_a_key", "without_placeholders"]
