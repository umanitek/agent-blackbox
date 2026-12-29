"""File Shield's dashboard card: what it protects, whether agents were refused, and whether the
real-time watch is running.

Protection runs inside Blackbox's own guard, so a protected item is protected whenever the shield
is on — no helper needed. The real-time watch (changes inside protected items and watched
folders) is the system protection helper's: without it the card says so plainly. An add-on
(fingerprints and file reputation, say) may decorate the card.
"""

from __future__ import annotations

from ...kernel.config import load_blackbox_config
from ...kernel import agent_hosts, system_helper
from ..contract import ShieldMode, ShieldStatus, StatusRow, StatusSection
from . import changes, events, mode as mode_module, refusals, sandbox
from .protect import is_folder

#: Items listed on the card before "and N more".
MAX_ROWS = 8


def _items_section(mode: ShieldMode) -> StatusSection:
    items = mode_module.protected(mode)
    counts: dict[str, int] = {}
    for hit in events.hits():
        counts[hit["item"]] = counts.get(hit["item"], 0) + 1
    rows = tuple(StatusRow(icon="folder" if is_folder(item) else "file", state="on", text=item,
                           sub=f"{counts[item]} refused" if counts.get(item) else "No agent has tried")
                 for item in items[:MAX_ROWS])
    if len(items) > MAX_ROWS:
        rows += (StatusRow(icon="more", state="on", text=f"and {len(items) - MAX_ROWS} more"),)
    defaults = load_blackbox_config().protected_paths
    if not items:   # BBD-018: never "nothing protected" while the defaults are enforced
        rows = (StatusRow(icon="file", state="off", text="Nothing added yet" if defaults else "Nothing protected yet",
                          sub="Add a file or folder no AI agent may touch."),)
    return StatusSection("Protected from every AI agent", f"{OWN_ENFORCED}.", rows)


#: How a path protected by default is enforced — the words every page shows beside one. WHY not
#: "refused to every agent" (found on a packaged install, 2026-12-04): these are the engine's
#: ``protected_paths`` (``user-protected``), which Audit mode flags and lets through; only File
#: Shield's own list is refused in every mode. A page never says more than is enforced.
DEFAULTS_ENFORCED = "Refused in Block mode, flagged in Audit mode"
#: How a path on File Shield's own list (the person's) is enforced: refused in every mode.
OWN_ENFORCED = "Refused in Audit and Block mode, by any route an agent's tools take"
#: What the person's own items read while File Shield is OFF. WHY: their refusal runs inside Blackbox's guard, which
#: the switch turns off, so with the shield off nothing refuses them — the list must say so, never read "enforced"
#: back from the saved list (BB-410, LES-166). The built-in items are enforced from install whatever the switch says.
OWN_OFF = "Not protected while File Shield is off"


def _defaults_section() -> StatusSection:
    """What Blackbox protects from install, whatever is on File Shield's own list."""
    defaults = load_blackbox_config().protected_paths
    rows = tuple(StatusRow(icon="file", state="on", text=item, sub=DEFAULTS_ENFORCED) for item in defaults[:MAX_ROWS])
    if len(defaults) > MAX_ROWS:
        rows += (StatusRow(icon="more", state="on", text=f"and {len(defaults) - MAX_ROWS} more"),)
    return StatusSection("Protected by default", f"Credential stores and Blackbox's own files, from install. {DEFAULTS_ENFORCED}.", rows)


def _watch_section(mode: ShieldMode) -> StatusSection:
    installed = system_helper.installed()
    last = changes.recent(1)
    row = (StatusRow(icon="live", state="on", text="Watching in real time",
                     sub=f"{len(mode_module.watch_paths(mode))} places; last change {last[0].path}" if last
                     else f"{len(mode_module.watch_paths(mode))} places")
           if installed else
           StatusRow(icon="live", state="needs-helper", text="Real-time watch needs the system protection helper",
                     sub=system_helper.INSTALL_HOW))
    held = refusals.held_counts()
    rows = (row,)
    if held:   # the review: a flood of refusals reaches the person on the card, not only the log
        top = ", ".join(f"{count} {label}" for label, count in sorted(held.items(), key=lambda pair: -pair[1])[:4])
        rows += (StatusRow(icon="!", state="warn", text="Sandbox refusals held back (an agent kept retrying)", sub=top),)
    return StatusSection("Real-time watch", "Changes inside protected items and new files in watched folders.", rows)


#: What the person does about an agent running without its internet limit (a running sandbox can not be tightened).
RESTART_IT = ("It can reach the internet directly until it ends. Quit it and start it again.")


def _internet_limit_section() -> tuple[StatusSection, ...]:
    """Each running agent that started without its internet limit, by name (``blackbox status`` prints these warnings
    too); no section when there is none."""
    limits = sandbox.internet_limits()
    if limits is None:
        return ()
    rows = tuple(StatusRow(icon="!", state="warn", sub=RESTART_IT,
                           text=f"{_agent_name(each.agent)} (process {each.pid}) is running without its internet limit")
                 for each in limits.without)
    if limits.could_not_tell:
        rows += (StatusRow(icon="!", state="warn", text="Blackbox could not check the internet limit of every running agent",
                           sub="Quit your running agents and start them again."),)
    return (StatusSection("Internet limit", "Agents that started without the limit they should have.", rows),) if rows else ()


def _agent_name(agent: str) -> str:
    host = agent_hosts.BY_ID.get(agent)
    return host.name if host is not None else agent_hosts.HERMES_NAME if agent == agent_hosts.HERMES_ID else agent


def build(mode: ShieldMode) -> ShieldStatus:
    """The card for *mode*."""
    return ShieldStatus(shield_id=mode_module.SHIELD_ID, mode=mode, blocking=load_blackbox_config().mode == "block",
                        sections=(*_internet_limit_section(), _items_section(mode), *((_defaults_section(),) if load_blackbox_config().protected_paths else ()),
                                  _watch_section(mode)) if mode.enabled else ())
