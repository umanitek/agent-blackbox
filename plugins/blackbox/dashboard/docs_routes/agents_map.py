"""The agents map behind "What Blackbox protects" as the engine's public record (``engine.models.AgentMap``), for v1's
``agents.map`` (a companion app's Agents screen, DEC-298).

It is exactly what ``GET /api/docs/agents`` serves (:func:`.agent_registry.docs_section`: the registry with what is
installed here, the version notice, the engine's version and the prompt-text statement), read once and typed here,
beside the registry it reads. WHY here and wired in (``engine.Wiring(agents_map=read)``, set by ``create_app``): the
engine may not import the dashboard, and the registry's JSON ships as the dashboard's package data.

Pattern: **Adapter** (the registry's rows in, the typed records out).

Usage::

    read()   # -> engine.models.AgentMap
"""

from __future__ import annotations

from typing import Any, Mapping

from ...engine import models
from .agent_registry import docs_section


def _text(row: Mapping[str, Any], name: str) -> str:
    return str(row.get(name) or "")


def _coverage(row: Mapping[str, Any]) -> models.AgentMapCoverage:
    return models.AgentMapCoverage(**{name: _text(row, name) for name in (
        "os", "launch", "layer", "status", "status_label", "result", "agent_version", "os_version", "date", "blackbox",
        "how", "why")})


def _entry(agent: Mapping[str, Any]) -> models.AgentMapEntry:
    profiles, installed = agent.get("profiles") or {}, agent.get("installed")
    return models.AgentMapEntry(
        id=_text(agent, "id"), name=_text(agent, "name"), processes=_text(agent, "processes"),
        home_env=_text(agent, "home_env"),
        profiles=models.AgentMapProfiles(**{name: _text(profiles, name) for name in ("macos", "linux", "windows")}),
        sub_agents=_text(agent, "sub_agents"), not_covered=tuple(str(each) for each in agent.get("not_covered") or ()),
        sources=tuple(models.AgentMapSource(url=_text(row, "url"), read=_text(row, "read")) for row in agent.get("sources") or ()),
        scopes=tuple(models.AgentMapScope(scope=_text(row, "scope"), where=_text(row, "where"), hooked=row.get("hooked") is True,
                                          note=_text(row, "note")) for row in agent.get("scopes") or ()),
        launch_modes=tuple(models.AgentMapLaunch(mode=_text(row, "mode"), how=_text(row, "how"),
                                                 hooks_run=row.get("hooks_run") is True, note=_text(row, "note"))
                           for row in agent.get("launch_modes") or ()),
        events=tuple(models.AgentMapEvent(event=_text(row, "event"), kind=_text(row, "kind"), hooked=row.get("hooked") is True,
                                          why=_text(row, "why")) for row in agent.get("events") or ()),
        coverage=tuple(_coverage(row) for row in agent.get("coverage") or ()),
        installed=models.AgentMapInstalled(path=_text(installed, "path"), version=_text(installed, "version"))
        if isinstance(installed, Mapping) else None,
        version_notice=_text(agent, "version_notice"))


def _terms(words: Any) -> tuple[models.AgentMapTerm, ...]:
    """A layer's or a status's words (the registry's ``{id: words}``) as terms, in the registry's order."""
    return tuple(models.AgentMapTerm(id=str(key), words=str(text)) for key, text in (words or {}).items())


def read() -> models.AgentMap:
    """The agents map now, from the one read the Docs page makes."""
    found = docs_section()
    return models.AgentMap(schema=int(found.get("schema") or 0), updated=_text(found, "updated"),
                           blackbox=_text(found, "blackbox"), engine_version=_text(found, "engine_version"),
                           prompt_text=_text(found, "prompt_text"), layers=_terms(found.get("layers")),
                           statuses=_terms(found.get("statuses")),
                           agents=tuple(_entry(agent) for agent in found.get("agents") or ()))


__all__ = ["read"]
