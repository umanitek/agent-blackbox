"""Judging one tool call for a caller that is NOT the acting agent's own hook (``/api/guard/verdict``,
``/api/guard/after`` and v1's ``check.run``): the ONE rule for what such a caller gets.

WHY (security review V1, V2, V3; repeated by the review of the v1 line, whose ``check.run`` had skipped it): a local
program that is not the agent's hook may ask what Blackbox makes of a call, but it may not make Blackbox act on a
repository it names, nor choose the folder relative names are read in.

* **Judge only** (``act=False``): no git-settings snapshot is taken (before) or taken back (after) — nothing it asks
  changes what a real hook later compares against.
* **Its own folder**: a caller without the owner key is judged in the folder of the process holding the connection,
  narrowed to the one it names only when that is inside it (``kernel.path_spelling.narrowed_folder``); the owner
  (``trusted_folder``) keeps the folder it names.
* **A bounded name**: a tool name longer than :data:`MAX_TOOL_NAME_CHARS` keeps its two ends (an MCP server chooses
  its tools' names); a folder longer than :data:`MAX_CWD_CHARS` is cut.

Usage::

    caller_verdict("bash", {"command": "ls"}, asked_cwd=body_cwd, own_cwd=asker.cwd, agent=asker.agent)
    caller_verdict(name, args, asked_cwd=..., own_cwd=..., after=True)   # what the call left, after it ran
"""

from __future__ import annotations

from typing import Any

from ...kernel import path_spelling

#: The longest tool name kept; of a longer one its two ends.
MAX_TOOL_NAME_CHARS = 120
#: The longest working folder accepted (where a relative script or lockfile is looked for).
MAX_CWD_CHARS = 500


def kept_tool_name(name: str) -> str:
    """*name*, or its two ends around an ellipsis when it is longer than :data:`MAX_TOOL_NAME_CHARS`."""
    if len(name) <= MAX_TOOL_NAME_CHARS:
        return name
    half = MAX_TOOL_NAME_CHARS // 2
    return name[:half - 1] + "…" + name[-half:]


def caller_verdict(tool_name: str, args: Any, *, asked_cwd: str, own_cwd: str, agent: str = "",
                   trusted_folder: bool = False, after: bool = False) -> Any:
    """The verdict for one call asked by a caller that is not the agent's hook (see the module doc): the before
    verdict, or with *after* what the call left. *own_cwd*: the asking process's folder, as Blackbox found it."""
    from ... import guard   # WHY here, and the package: its judges are loaded lazily, and tests replace them there
    asked = asked_cwd[:MAX_CWD_CHARS] if isinstance(asked_cwd, str) else ""
    folder = asked if trusted_folder else path_spelling.narrowed_folder(own_cwd, asked)
    judge = guard.after_tool_call_verdict if after else guard.tool_call_verdict
    return judge(tool_name=kept_tool_name(tool_name), args=args, agent=agent, cwd=folder, act=False)


__all__ = ["MAX_CWD_CHARS", "MAX_TOOL_NAME_CHARS", "caller_verdict", "kept_tool_name"]
