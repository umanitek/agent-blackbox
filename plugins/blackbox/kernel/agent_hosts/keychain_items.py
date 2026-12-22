"""Each coding agent's OWN keychain items: the service names it keeps its sign-in under — the ONE definition the
keychain go-between (``shields.files.sandbox.brokered.keychain_items``) serves without asking, in the keychain's ask
("own items only") and allow modes, for reading, saving and deleting alike (BB-114; LES-137).

Checked against each agent's own program or documentation (2026-12-21):

* Claude Code: ``Claude Code`` (an API key), ``Claude Code-credentials`` (its sign-in; a configuration folder of its
  own adds a suffix, ``Claude Code-credentials-<id>``), ``Claude Code-write-check`` and ``Claude Code-doctor-probe``
  (items it writes to test the keychain) — the names in its program's ``security`` calls;
* Codex: ``Codex Auth`` (its sign-in) and ``Codex MCP Credentials`` (MCP servers' sign-ins), in its program;
* Gemini CLI: ``gemini-cli-oauth`` (its sign-in, its keychain token store);
* GitHub Copilot CLI: ``copilot-cli`` (its documented keychain item).

The other agents in the catalogue keep their sign-in in their own files, not the keychain: none is listed for them,
so every item they touch is asked for as another tool's.

Usage::

    own_item("claude-code", "Claude Code-credentials")   # True
    own_item("codex", "Claude Code")                     # False: never another agent's item
"""

from __future__ import annotations

#: agent id -> the exact service names of its own items.
OWN_SERVICES: dict[str, frozenset[str]] = {
    "claude-code": frozenset({"Claude Code", "Claude Code-credentials", "Claude Code-write-check", "Claude Code-doctor-probe"}),
    "codex": frozenset({"Codex Auth", "Codex MCP Credentials"}),
    "gemini-cli": frozenset({"gemini-cli-oauth"}),
    "copilot-cli": frozenset({"copilot-cli"}),
}
#: agent id -> the service names that carry a suffix of the agent's own (Claude Code's sign-in for a configuration
#: folder of its own: ``Claude Code-credentials-<id>``).
OWN_SERVICE_PREFIXES: dict[str, tuple[str, ...]] = {"claude-code": ("Claude Code-credentials-",)}


def own_item(agent: str, service: str) -> bool:
    """True when keychain item *service* is one *agent* keeps its own sign-in under."""
    return bool(agent) and (service in OWN_SERVICES.get(agent, frozenset())
                            or service.startswith(OWN_SERVICE_PREFIXES.get(agent, ())))


__all__ = ["OWN_SERVICES", "OWN_SERVICE_PREFIXES", "own_item"]
