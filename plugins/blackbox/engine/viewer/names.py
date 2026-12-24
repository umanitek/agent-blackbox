"""The names and closed words the read-only view may read (DEC-332; the security lead's rulings on the field review,
AU1): a word Blackbox's own code writes, or a name a catalogue holds, reads as it is; a word or name the person (or
their agent, or an MCP server they added) chose reads as a generic label, or, for an id, as the view's opaque id
(``viewer.opaque``, applied by the reductions in the package entry).

Every list here is read from its ONE definition, never copied:

* agents: the hook hosts' catalogue (``kernel.agent_hosts``: ``BY_ID``, ``HERMES_ID``, each host's ``name``) and the
  attach kinds (``engine.readings.AGENT_NAMES``: Hermes, OpenClaw);
* tools: the privacy-safe report vocabulary (``community.canonical_tool``: a host tool verbatim, an MCP-named tool
  ``mcp-tool``, anything else ``other``) — the rule outbound reports already follow, for the same reason (a private
  tool's name can name a company or a project);
* an instance's end and wait: the tracker's own words (``agent_hooks.tracking.OWN_END_REASONS``, ``WAITING_FOR``);
* public lists: the lists Network Shield ships (``shields.front.BUILT_IN_LISTS``).

Usage::

    is_catalogue_agent("claude-code")            # True; "custom:mine" -> False
    agent_name("mine")                           # "a custom agent"; "Claude Code" as given
    agent_label("hermes", "Hermes · coder")      # "Hermes" (the kind's catalogue name)
    tool("mcp__server__send")                    # "an MCP tool"; "Bash" as given; "Grep" ""
    end_reason("logout")                         # ""; "process-exit" as given
"""

from __future__ import annotations

from collections.abc import Collection

from ...kernel import agent_hosts
from .. import readings

#: What the view reads for a name the person chose: an agent's, a list's.
CUSTOM_AGENT = "a custom agent"
ADDED_LIST = "A list you added"
#: What the view reads for a tool an MCP server named (the server's and the tool's names are the person's choice).
MCP_TOOL = "an MCP tool"
#: The label of a shield event's fact that names the agent (``shields.contract.EventFact``).
AGENT_FACT = "Agent"

CATALOGUE_AGENT_IDS = frozenset(agent_hosts.BY_ID) | {agent_hosts.HERMES_ID} | frozenset(readings.AGENT_NAMES)
CATALOGUE_AGENT_NAMES = (frozenset(host.name for host in agent_hosts.HOSTS) | {agent_hosts.HERMES_NAME}
                         | frozenset(readings.AGENT_NAMES.values()))
#: The report vocabulary's word for a tool named the MCP way.
_REPORT_MCP_TOOL = "mcp-tool"


def is_catalogue_agent(agent_id: str) -> bool:
    return agent_id in CATALOGUE_AGENT_IDS


def agent_name(name: str) -> str:
    """*name* when a catalogue holds it, it is empty, or it is Blackbox's own word for an agent it could not name
    (``kernel.agent_hosts.UNKNOWN_AGENT``: Blackbox's, not a name the person chose), else :data:`CUSTOM_AGENT`."""
    return name if not name or name in CATALOGUE_AGENT_NAMES or name == agent_hosts.UNKNOWN_AGENT else CUSTOM_AGENT


def agent_label(kind: str, label: str) -> str:
    """A card's label (a folder's or a profile's name: "Hermes · coder") as the view reads it: a catalogue name as
    given, else the catalogue name of its *kind*, else :data:`CUSTOM_AGENT`; "" stays "" (a card with no label)."""
    if not label or label in CATALOGUE_AGENT_NAMES:
        return label
    if not is_catalogue_agent(kind):
        return CUSTOM_AGENT
    return readings.AGENT_NAMES.get(kind) or agent_hosts.product_name(kind)


def agent_fact(value: str) -> str:
    """The "Agent" fact's value (an agent id, or the shield's own name for it): a catalogue id or name as given, else
    :data:`CUSTOM_AGENT`."""
    return value if not value or is_catalogue_agent(value) else agent_name(value)


def tool(name: str) -> str:
    """A tool's name as the view reads it: a host tool as given (its case kept: "Bash"), an MCP-named tool
    :data:`MCP_TOOL`, any other "" — fail closed. WHY "" and not the name: no catalogue of every agent's built-in
    tools exists, and an MCP tool is not always named the MCP way (Windsurf hands over the server's bare tool name),
    so only a name the report vocabulary vouches for is shown."""
    from ... import community   # the report vocabulary; read only when the view reads a tool
    reported = community.canonical_tool(name)
    if reported == name.strip().lower():
        return name
    return MCP_TOOL if reported == _REPORT_MCP_TOOL else ""


def closed_word(word: str, words: Collection[str]) -> str:
    """*word* when it is one of *words*, else ""."""
    return word if word in words else ""


def end_reason(word: str) -> str:
    """An instance's end reason, read only when the tracker wrote it itself (an agent's own word is the agent's)."""
    from ... import agent_hooks
    return closed_word(word, agent_hooks.tracking.OWN_END_REASONS)


def waiting_for(words: str) -> str:
    """What an instance waits for, read only in the tracker's own words."""
    from ... import agent_hooks
    return closed_word(words, frozenset(agent_hooks.tracking.WAITING_FOR.values()))


def built_in_list(list_id: str) -> bool:
    """True for a list Network Shield ships (its id and name are Blackbox's); a list added beside them is not."""
    from ... import shields
    return list_id in shields.front.BUILT_IN_LISTS


__all__ = ["ADDED_LIST", "AGENT_FACT", "CATALOGUE_AGENT_IDS", "CATALOGUE_AGENT_NAMES", "CUSTOM_AGENT", "MCP_TOOL",
           "agent_fact", "agent_label", "agent_name", "built_in_list", "closed_word", "end_reason", "is_catalogue_agent",
           "tool", "waiting_for"]
