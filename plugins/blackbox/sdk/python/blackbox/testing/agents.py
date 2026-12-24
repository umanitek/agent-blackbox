"""The test engine's agents operations: ``agents.list``, the instances (``agents.instances``, ``agents.instance``)
and the coverage (``agents.coverage``), served from the lists a test may change (``fake.agents``, ``.instances``,
``.coverage``)."""

from __future__ import annotations

import time
from typing import Callable

from .. import models


#: The fresh test engine's one running session.
SESSION = "claude-code:0000000000000001"


def seeded() -> tuple[list[models.AgentInstance], list[models.AgentCoverage]]:
    """One running Claude Code session and its coverage row: what a fresh test engine serves."""
    now = time.time()
    return ([models.AgentInstance(id=SESSION, agent="claude-code", kind="session", status="live",
                                  started=now, last=now, project="demo")],
            [models.AgentCoverage(agent="claude-code", name="Claude Code", state="hooked")])


def seeded_details() -> tuple[dict[str, list[models.AgentAction]], list[models.AgentProfile]]:
    """The session's one action and Claude Code's one home: what a fresh test engine serves."""
    return ({SESSION: [models.AgentAction(at=time.time(), kind="pre_tool", tool="bash", what="ls", verdict="allow")]},
            [models.AgentProfile(agent="claude-code", home="~/.claude", config="~/.claude/settings.json", hooked=True)])


def serve(fake, op: str, ident: str, query: dict, *, plain: Callable[[object], object],
          missing: Callable[[], object]) -> object:
    """The answer to one agents operation (*plain*: a record as JSON; *missing*: the test engine's 404)."""
    if op == "agents.instances":
        ended = query.get("state") == "ended"
        return {"items": plain([item for item in fake.instances if (item.status == "ended") == ended]), "next_cursor": None}
    if op == "agents.instance":
        return next((item for item in fake.instances if item.id == ident), None) or missing()
    if op == "agents.instance_actions":
        found = fake.actions.get(ident)
        return {"items": plain(found), "next_cursor": None} if found is not None else missing()
    if op == "agents.process":
        return models.AgentProcess(pid=int(ident) if ident.isdigit() else 0)
    rows = {"agents.list": fake.agents, "agents.coverage": fake.coverage, "agents.profiles": fake.profiles}.get(op)
    return {"items": plain(rows), "next_cursor": None} if rows is not None else missing()


__all__ = ["SESSION", "seeded", "seeded_details", "serve"]
