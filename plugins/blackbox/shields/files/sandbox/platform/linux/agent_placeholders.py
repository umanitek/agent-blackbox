"""The "no hooks" form of every closed file an agent or Hermes reads (security finding, HIGH:
on Linux a sandboxed agent could CREATE a closed file missing at start — the launcher closes a
place by mounting over it, and a missing one gets no mount).

:mod:`.placeholders` makes each missing one first, holding what reads exactly as its absence:

* a settings file an agent shares with the person (Claude Code, Codex, Gemini CLI, Devin's
  switch files): ``{}`` — no settings;
* a hooks file of the agent's own form (``flat`` / ``own-json``): that form with no hooks, from
  the ONE catalogue (``kernel.agent_hosts``: Cursor's ``"version": 1``);
* Cline's per-event script: a hook that lets the task go on (``{"cancel": false}``);
* an agent plugin (OpenCode 1 and 2, Cline's SDK plugin): a plugin with no hooks;
* Hermes' ``.env``: empty; its ``config.yaml``: only the config-version stamp Hermes is at now (review:
  an EMPTY one read as version 0, "below the support floor", and skipped Hermes' config migrations;
  a missing one reads as current, and so does this); its saved plugin catalogue: empty, which Hermes
  reads as no saved copy and fetches again (a valid but empty catalogue would count as fresh).

Every script and plugin form carries ``kernel.agent_hosts.PLACEHOLDER_MARK`` (JSON can hold no
comment: Blackbox's installer merges into or overwrites a JSON form anyway): Blackbox's hook installer then
replaces it as its own and never counts it as Blackbox's hook installed. Only an agent that is on
this machine (``Host.installed``) gets its placeholders: making ``~/.cursor`` on a machine without
Cursor would make it LOOK installed (its sign is that folder) and fill the home with seven agents'
folders. An absent agent's files stay with the hook layer, which refuses the writes.

Usage::

    found = forms(home)                  # {path: Placeholder}, every closed agent and Hermes file
    found[path].text, found[path].mode
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from ......kernel import agent_hosts, constants
from ......kernel.agent_hosts import PLACEHOLDER_MARK, hook_switches
from ... import own_places

#: The mode of a placeholder an agent runs (Cline's hook scripts); others take the placeholders' own.
RUN_MODE = 0o755


@dataclass(frozen=True)
class Placeholder:
    """What a missing closed file is made as: *text*, *mode* (None: the placeholders' default) and
    the *agent* that reads it ("" for Hermes, which is always here)."""

    text: str
    mode: int | None
    agent: str


_SCRIPT = (f"#!/bin/sh\n# {PLACEHOLDER_MARK}: does what a missing Cline hook does: the task goes on.\n"
           "cat >/dev/null\nprintf '%s\\n' '{\"cancel\": false}'\n")
_PLUGINS = {
    "plugin": f"// {PLACEHOLDER_MARK}: an OpenCode plugin that hooks nothing, as if there were none.\nexport {{}};\n",
    "opencode-v2": f"// {PLACEHOLDER_MARK}: an OpenCode 2 plugin that hooks nothing.\n"
                   "export default { id: \"blackbox-placeholder\", async setup() {} };\n",
    "cline-plugin": f"// {PLACEHOLDER_MARK}: a Cline SDK plugin that hooks nothing.\n"
                    "export default { name: \"blackbox-placeholder\", manifest: { capabilities: [] }, setup() {} };\n",
}
_JSON_SETTINGS = "{}\n"


def _hooks_file(host: agent_hosts.Host) -> str:
    """*host*'s hooks file with no hooks, in the form Blackbox writes it."""
    if host.style == "nested":
        return _JSON_SETTINGS
    document = {"version": 1, "hooks": {}} if host.style == "own-json" else {**host.extra, "hooks": {}}
    return json.dumps(document) + "\n"


def forms(home: str) -> dict[str, Placeholder]:
    """``{absolute path: Placeholder}`` for every closed agent hook file, switch file and Hermes
    settings file under *home*. A closed file missing here has no known "no hooks" form: the drift
    test over ``no_write_files`` fails until one is added (LES-137)."""
    root = Path(home)
    out: dict[str, Placeholder] = {}
    for host in agent_hosts.HOSTS:
        target = host.config_path(root)
        if host.style == "scripts":
            out.update({str(target / event): Placeholder(_SCRIPT, RUN_MODE, host.id) for event in host.events})
        elif host.style == "plugin":
            out[str(target)] = Placeholder(_PLUGINS["plugin"], None, host.id)
        else:
            out[str(target)] = Placeholder(_hooks_file(host), None, host.id)
        for path, (_relative, form) in zip(host.companion_paths(root), host.companions):
            out[str(path)] = Placeholder(_PLUGINS[form], None, host.id)
    for entry in hook_switches.switch_files():
        path = os.path.join(home, entry.path)
        if entry.level == hook_switches.USER and not entry.agent_writes and path not in out and path.endswith(".json"):
            out[path] = Placeholder(_JSON_SETTINGS, None, entry.agent)
    hermes = constants.hermes_root()
    for name in own_places.SETTINGS_NAMES:
        text = "" if name != HERMES_CONFIG else _current_config_stamp()
        if text is not None:
            out[str(hermes / name)] = Placeholder(text, None, "")
    out.update({path: Placeholder("", None, "") for path in agent_hosts.hermes_catalog.files()})
    return out


#: Hermes' settings file whose placeholder carries the version stamp.
HERMES_CONFIG = "config.yaml"


def _current_config_stamp() -> str | None:
    """``_config_version: <the version this Hermes writes>``; None (no placeholder: fail-open) when
    Hermes' config module can not be read."""
    try:
        from hermes_cli.config import DEFAULT_CONFIG   # lazy: the host's own module
        version = int(DEFAULT_CONFIG.get("_config_version", 1))
    except (ImportError, AttributeError, TypeError, ValueError):   # no placeholder, never a broken one
        return None
    return f"_config_version: {version}\n" if version > 0 else None


def wanted(home: str) -> dict[str, Placeholder]:
    """:func:`forms` for the agents on this machine (and Hermes): the ones worth a placeholder."""
    here = {host.id for host in agent_hosts.HOSTS if host.installed(Path(home))}
    return {path: form for path, form in forms(home).items() if not form.agent or form.agent in here}


__all__ = ["RUN_MODE", "Placeholder", "forms", "wanted"]
