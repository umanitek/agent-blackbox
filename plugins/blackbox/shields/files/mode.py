"""File Shield's setting: on or off, the files and folders the person protected from every AI
agent, and the folders where new files arrive (watched).

Product decision (2026-11-21): File Shield is an active defence, not a reactive watcher —
an item the person protects can not be touched by any AI agent by any route (file tools, shell,
code, MCP tools, any agent), in Audit mode as well as Block mode (their own explicit rule). Adding
an item applies at once; removing one turns protection down and waits for the person's approval
(``approvals``: ``protected`` is a protecting list). Off (the default) it protects and watches
nothing.

Config, under ``plugins.entries.blackbox``::

    shields:
      file-shield:
        enabled: true
        protected: ["~/Documents/Taxes", "~/.config/my-app/token.json"]   # nothing may touch these
        folders: ["~/Downloads"]                                          # new files reported (default ~/Downloads)
        sandboxed: ["claude-code", "codex"]                               # agents started inside the OS sandbox (Layer 2)

``sandboxed`` lists the coding agents Blackbox starts inside an operating-system sandbox built from
the protected list (``sandbox/``): a protecting list, so adding one applies at once and removing one
waits for approval. Empty until the sandbox default picks the agents found here (``sandbox.defaults``,
gated off until the system-level VM test passes); an agent the person took out (``sandbox_declined``)
is never picked again.

An item is ADDED in ONE canonical spelling (LES-105): written from the home folder (``~/…``)
when it is inside it, absolute otherwise, with ``..`` folded away and an existing link resolved —
so ``$HOME/Docs/../Taxes`` and ``~/Taxes`` are the same item and cannot be added twice. From then on
its stored text is never rewritten (``setting_lists.saved``): the place it protects is read from that
text each time (:class:`StoredItem`), and an item that protects nothing right now stays on the list,
shown with its problem. The whole disk, the home folder itself, the folders that hold every
user (``/Users``) and the operating system's own folders (``/etc``, ``/usr``, ``/System``… and
anything inside them) are refused, judged on the resolved path: protecting them would stop every
agent from working at all.

Usage::

    mode = current()
    with one_resolution():   # a change judged and applied here names the same places throughout
        ...
    protected(mode)        # ("~/Documents/Taxes",)
    watch_paths(mode)      # absolute paths the system protection helper watches in real time
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterator, Mapping, Optional

from ..contract import SettingField, SettingOption, ShieldMode
from ..setting_lists import EVERY_CHOICE, ListRule, StoredLists, asked_wrongly, full, kept, saved, saved_lists, saved_section

SHIELD_ID = "file-shield"
OPT_PROTECTED = "protected"
OPT_FOLDERS = "folders"
OPT_SANDBOXED = "sandboxed"
#: The agents the person took OUT of the sandbox: the sandbox default never picks them again
#: (``sandbox.defaults``). Kept by :func:`validate`, never shown as a field; an allow-list (adding
#: to it turns protection down, so it rides on the approved removal from ``sandboxed``).
OPT_DECLINED = "sandbox_declined"
DEFAULT_FOLDERS = ("~/Downloads",)
#: Most items the person may protect, and most folders watched for new files.
MAX_PROTECTED = 200
MAX_FOLDERS = 10
#: The longest item, as written.
MAX_ITEM_CHARS = 1024
#: The pattern Settings checks each protected line against (the validator is the authority).
ITEM_PATTERN = r"^(~|/)[^\x00]{1,1023}$"
#: The pattern Settings checks each watched folder against: a path from the home folder.
FOLDER_PATTERN = r"^~/[^\x00]{1,200}$"
#: Places too broad to protect: protecting them would stop every agent working at all.
#: Checked on the RESOLVED path, so macOS's /tmp and /var are named as they resolve too (/private/…).
# no-tmp: ok — a place too broad to protect (it names the system's temp folder), never scratch space
_TOO_BROAD = frozenset({"/", "/Users", "/home", "/Volumes", "/private", "/System", "/var", "/tmp", "/private/tmp", "/private/var",
                        "/Applications", "/opt", "/srv", "/mnt", "/media"})
#: The operating system's own folders: neither they nor anything inside them may be protected (a
#: protected /etc cut every sandboxed agent off from TLS — its certificates live there). Checked on
#: the RESOLVED path, so ``~/../../etc`` and ``/etc`` are both /private/etc on macOS (FIX-0565).
_SYSTEM_ROOTS = ("/System", "/Library", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/private/var", "/var",
                 "/dev", "/cores", "/boot", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/sys", "/run", "/root")

ENGAGE_HELP = ("Protect the files and folders you choose from every AI agent — Hermes, Blackbox's assistant, "
               "Claude Code, Codex, Cursor, Gemini, Copilot, Windsurf, Cline, OpenCode, OpenClaw and their MCP "
               "tools. An agent is refused any access to them by any route (opening, copying, listing, moving, "
               "deleting, a shell command or code), in Audit mode too, and every attempt is shown to you. "
               "Also watches the folders where new files arrive. Off stops all of it.")


def _home() -> str:
    return os.path.realpath(os.path.expanduser("~"))


#: What each path resolved to, for the duration of :func:`one_resolution` (None outside it).
_RESOLVED: ContextVar[Optional[dict[str, Optional[str]]]] = ContextVar("blackbox_resolved_items", default=None)


@contextmanager
def one_resolution() -> Iterator[None]:
    """Within this block (and the threads it hands work to) :func:`canonical_item` resolves each path
    ONCE and keeps that answer, so a path means one place from the first check to the last write. The
    approval gate holds one block around judging and applying a request: what is written is what was
    judged. A block inside another joins the outer one."""
    if _RESOLVED.get() is not None:
        yield
        return
    token = _RESOLVED.set({})
    try:
        yield
    finally:
        _RESOLVED.reset(token)


def canonical_item(value: Any) -> Optional[str]:
    """*value* as ONE spelling of a protected item (see the module doc); None when it is not a path
    from the home folder or the root, or names a place too broad to protect. Resolved once per
    :func:`one_resolution` block."""
    text = str(value or "").strip()
    kept_answers = _RESOLVED.get()
    if kept_answers is None:
        return _resolve_item(text)
    if text not in kept_answers:
        item = kept_answers[text] = _resolve_item(text)
        if item is not None:
            kept_answers.setdefault(item, item)   # the answer is canonical itself: never followed again
    return kept_answers[text]


def _resolve_item(text: str) -> Optional[str]:
    """:func:`canonical_item` of the trimmed *text*, read from the disk now."""
    if not text or len(text) > MAX_ITEM_CHARS or "\x00" in text or "\n" in text:
        return None
    for variable in ("${HOME}", "$HOME"):
        if text.startswith(variable):
            text = "~" + text[len(variable):]
    if not (text.startswith("~/") or text.startswith("/")):
        return None
    real = os.path.realpath(os.path.expanduser(text))
    home = _home()
    if real in _TOO_BROAD or real == home or home.startswith(real.rstrip("/") + "/"):
        return None
    if any(real == root or real.startswith(root + "/") for root in _SYSTEM_ROOTS) and not real.startswith(home + "/"):
        return None   # the system's own folders, however spelled (a home under /var/… stays the person's)
    return "~" + real[len(home):] if real.startswith(home + "/") else real


class StoredItem(str):
    """One entry of the protected list, by the text it is listed by; *place*: the canonical item it
    protects now, None when its text names nothing that can be protected at the moment."""

    place: Optional[str]

    def __new__(cls, text: str) -> StoredItem:
        item = super().__new__(cls, text)
        item.place = canonical_item(text)
        return item


def listed_text(raw: Any) -> Optional[str]:
    """The text a stored entry is listed by: trimmed, ``$HOME`` written as ``~``, nothing resolved. None
    for an entry that is no path at all (it is never in force, and every save keeps it)."""
    text = str(raw or "").strip()
    for variable in ("${HOME}", "$HOME"):
        if text.startswith(variable):
            text = "~" + text[len(variable):]
    if len(text) > MAX_ITEM_CHARS or "\x00" in text or "\n" in text or not (not text or text.startswith(("~/", "/"))):
        return None
    return text


def normalise_folder(value: Any) -> Optional[str]:
    """A watched folder as ``~/Some/Folder`` (no trailing slash, no ``..``); None for anything else."""
    text = str(value or "").strip().rstrip("/")
    if not text.startswith("~/") or len(text) > 202 or "\x00" in text:
        return None
    parts = text[2:].split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    return text


def build(enabled: bool = False, protected: tuple[str, ...] = (), folders: Optional[tuple[str, ...]] = None,
          sandboxed: tuple[str, ...] = (), declined: tuple[str, ...] = ()) -> ShieldMode:
    """File Shield's mode (None: the default watched folders)."""
    return ShieldMode(enabled=enabled, options={OPT_PROTECTED: protected,
                                                OPT_FOLDERS: DEFAULT_FOLDERS if folders is None else folders,
                                                OPT_SANDBOXED: sandboxed, OPT_DECLINED: declined})


def protected(mode: ShieldMode) -> tuple[str, ...]:
    """The places *mode* protects now (``~/…`` or absolute) — empty while the shield is off."""
    places = (item.place if isinstance(item, StoredItem) else item for item in mode.options.get(OPT_PROTECTED, ()))
    return tuple(dict.fromkeys(place for place in places if place)) if mode.enabled else ()


def folders(mode: ShieldMode) -> tuple[str, ...]:
    """The folders *mode* watches for new files, as written (``~/…``)."""
    return tuple(mode.options.get(OPT_FOLDERS, ()))


def resolved(mode: ShieldMode, home: Optional[Path] = None) -> tuple[Path, ...]:
    """The watched folders as real paths, keeping only those inside the home folder."""
    home = (home or Path(os.path.expanduser("~"))).resolve()
    found = []
    for folder in folders(mode):
        path = (home / folder[2:]).resolve()
        if path == home or home in path.parents:
            found.append(path)
    return tuple(dict.fromkeys(found))


def watch_paths(mode: ShieldMode) -> tuple[str, ...]:
    """Every absolute path the system protection helper watches in real time while the shield is
    on: each protected item and each watched folder (empty while off)."""
    if not mode.enabled:
        return ()
    items = [os.path.realpath(os.path.expanduser(item)) for item in protected(mode)]
    return tuple(dict.fromkeys(items + [str(path) for path in resolved(mode)]))


def _agent_id(item: Any) -> Optional[str]:
    """*item* when it is an agent the sandbox can start (a catalogue id with a command-line
    launcher, not Windsurf, or the Hermes agent); None otherwise."""
    from ...kernel.agent_hosts import BY_ID, HERMES_ID
    if not isinstance(item, str) or (item != HERMES_ID and (item not in BY_ID or not BY_ID[item].commands or item == "windsurf")):
        return None
    return item


def _max_agents() -> int:
    from ...kernel.agent_hosts import BY_ID
    return len(BY_ID) + 1


def _section(entry: Mapping[str, Any]) -> Mapping[str, Any]:
    """File Shield's section of the ``blackbox`` config entry, as written ({} when absent)."""
    shields = entry.get("shields")
    section = shields.get(SHIELD_ID) if isinstance(shields, Mapping) else None
    return section if isinstance(section, Mapping) else {}


def _not_in_force(items: tuple[StoredItem, ...], stored: Any, where: str) -> tuple[str, ...]:
    """A sentence per listed item that protects nothing now, by its position (never its text)."""
    idle = {str(item) for item in items if item.place is None}
    return tuple(f"{where}[{index}] can not be protected as it is now: it stays on the list, not in force"
                 for index, raw in enumerate(stored if idle and isinstance(stored, list) else ()) if listed_text(raw) in idle)


def from_entry(entry: Mapping[str, Any]) -> ShieldMode:
    """The mode as the ``blackbox`` config entry states it (defaults when absent), each stored list
    read entry by entry (``setting_lists.kept``): a bad entry is dropped alone and named in the
    mode's ``problems``, every good one stays in force. The protected items are listed as stored, each
    with the place it protects (:class:`StoredItem`). A section there but unreadable raises (never read as "off")."""
    section = saved_section(entry, SHIELD_ID) or {}
    where = f"shields.{SHIELD_ID}."
    listed = kept(section.get(OPT_PROTECTED) or [], listed_text, MAX_PROTECTED, where + OPT_PROTECTED)
    items = tuple(StoredItem(text) for text in listed.values)
    chosen = (kept(section[OPT_FOLDERS], normalise_folder, MAX_FOLDERS, where + OPT_FOLDERS)
              if section.get(OPT_FOLDERS) is not None else None)
    agents = kept(section.get(OPT_SANDBOXED) or [], _agent_id, _max_agents(), where + OPT_SANDBOXED)
    declined = kept(section.get(OPT_DECLINED) or [], _agent_id, _max_agents(), where + OPT_DECLINED)
    mode = build(enabled=section.get("enabled") is True, protected=items,
                 folders=chosen.values if chosen else None, sandboxed=agents.values, declined=declined.values)
    problems = listed.problems + _not_in_force(items, section.get(OPT_PROTECTED), where + OPT_PROTECTED) + (chosen.problems if chosen else ()) + agents.problems + declined.problems
    return replace(mode, problems=problems) if problems else mode


def current() -> ShieldMode:
    """The mode in force now, read from the Hermes config like every other setting."""
    from ...kernel.config import shield_entry   # plugins.entries.blackbox, once per shields snapshot
    from ..modes import guarded   # a corrupt section keeps the last good mode (or the protective default), never "off"
    return guarded(SHIELD_ID, lambda: from_entry(shield_entry()))


#: Why a list is refused, per option.
_REFUSED = {
    OPT_PROTECTED: (f"protected must be a list of up to {MAX_PROTECTED} files or folders, "
                    "each written from ~/ or / — not the whole disk or your whole home folder"),
    OPT_FOLDERS: (f"folders must be a list of up to {MAX_FOLDERS} folders inside your "
                  "home folder, each written from ~/ (for example ~/Downloads)"),
    OPT_SANDBOXED: "sandboxed must list coding agents Blackbox knows (for example claude-code)",
}


def validate(payload: Mapping[str, Any]) -> tuple[str, dict[str, Any], list[str]]:
    """``("file-shield", section, errors)`` for ``payload["shields"]["file-shield"]``.

    Anything invalid is refused with a sentence and nothing is stored. A section that changes
    anything is written COMPLETE: a field the payload leaves out, and every entry of a list that the
    payload does not take off it, is written as it is stored (``setting_lists.saved_lists``)."""
    shields = payload.get("shields")
    raw = shields.get(SHIELD_ID) if isinstance(shields, Mapping) else None
    if raw is None or raw == {}:
        return SHIELD_ID, {}, []
    if not isinstance(raw, Mapping):
        return SHIELD_ID, {}, [f"shields.{SHIELD_ID} must be an object"]
    lists = stored_lists()
    stored = lists.stored
    updates: dict[str, Any] = {}
    errors: list[str] = []
    if "enabled" in raw:
        if isinstance(raw["enabled"], bool):
            updates["enabled"] = raw["enabled"]
        else:
            errors.append(f"shields.{SHIELD_ID}.enabled must be true or false")
    now = current()
    for key, chosen in saved_lists(raw, raw, stored, now.options, lists.rules).items():
        if chosen is None:
            # Said as it is: an entry that is not valid, or a list with no room for what is new.
            errors.append(f"shields.{SHIELD_ID}.{_REFUSED[key]}" if asked_wrongly(raw.get(key, []), stored.get(key), lists.rules[key])
                          else full(f"shields.{SHIELD_ID}.{key}", lists.rules[key].limit, [entry for entry in lists.unreadable() if entry.option == key]))
        else:
            updates[key] = chosen
    if errors or not updates:
        return SHIELD_ID, {}, errors
    section = {"enabled": now.enabled, OPT_PROTECTED: [str(item) for item in now.options.get(OPT_PROTECTED, ())],
               OPT_FOLDERS: list(folders(now)), OPT_SANDBOXED: list(now.options.get(OPT_SANDBOXED, ())), **stored, **updates}
    section[OPT_DECLINED] = saved(declined_after(now, section[OPT_SANDBOXED]), stored.get(OPT_DECLINED), _agent_id, _agent_id, EVERY_CHOICE)
    return SHIELD_ID, section, []


def stored_lists() -> StoredLists:
    """Each list option the person changes on Settings, as stored, with how it is stored."""
    from ...kernel.config import shield_entry
    return StoredLists(_section(shield_entry()), {
        OPT_PROTECTED: ListRule(canonical_item, MAX_PROTECTED, name=listed_text, what="a file or folder written from ~/ or /"),
        OPT_FOLDERS: ListRule(normalise_folder, MAX_FOLDERS, what="a folder inside your home folder, written from ~/"),
        OPT_SANDBOXED: ListRule(_agent_id, EVERY_CHOICE, what="a coding agent Blackbox knows")})


def declined_after(now: ShieldMode, sandboxed: list[str]) -> list[str]:
    """The agents the person has taken out of the sandbox once *sandboxed* is stored: the ones
    taken out now added, the ones put back now dropped — the person's choice, kept for good."""
    before = tuple(now.options.get(OPT_SANDBOXED, ()))
    declined = [*now.options.get(OPT_DECLINED, ()), *(agent for agent in before if agent not in sandboxed)]
    return [agent for agent in dict.fromkeys(declined) if agent not in sandboxed]


#: The plain line the dashboard shows under the sandbox choice (founder wording, 2026-11-22).
SANDBOX_HELP = ("Agents run inside Blackbox's sandbox: they can't use sudo, change their own hook settings or your shell "
                "startup files, or reach protected items. Turn off per agent if a tool you need doesn't work. "
                "Taking one off asks you first; a running agent keeps its protection until you restart it.")


def fields() -> list[SettingField]:
    """What Settings draws for File Shield: the engage switch first, as every shield."""
    return [
        SettingField("enabled", "toggle", "Engage File Shield", ENGAGE_HELP),
        SettingField(OPT_PROTECTED, "lines", "Protected from every AI agent",
                     "One file or folder per line, from ~/ or /. A folder protects everything inside it. "
                     "Removing one asks you first.", pattern=ITEM_PATTERN),
        SettingField(OPT_SANDBOXED, "multi-pick", "Run these agents inside the sandbox",
                     SANDBOX_HELP,
                     options=_agent_options()),
        SettingField(OPT_FOLDERS, "lines", "Folders to watch for new files",
                     f"One per line, written from your home folder (for example ~/Downloads). Up to {MAX_FOLDERS}.",
                     pattern=FOLDER_PATTERN),
    ]


def sandboxable() -> list:
    """The agents the sandbox can start (``kernel.agent_hosts.Host`` rows): every command-line
    agent but Windsurf (a GUI editor, relaunched instead), and the Hermes agent."""
    from ...kernel.agent_hosts import HERMES_ID, HERMES_NAME, HOSTS
    from types import SimpleNamespace
    return [host for host in HOSTS if host.commands and host.id != "windsurf"] + [SimpleNamespace(id=HERMES_ID, name=HERMES_NAME)]


def _agent_options() -> tuple[SettingOption, ...]:
    """One option per agent the sandbox can start, each with its REAL status on this machine
    (``sandbox.offer``: supported, not installed, or unavailable with the reason) — never an
    empty one (BB-SHIELDS-001)."""
    from .sandbox import offer   # lazy: the sandbox package imports this module
    agents = [(host.id, host.name) for host in sandboxable()]
    return tuple(SettingOption(id=agent, name=name, status=status, note=note)
                 for agent, name in agents for status, note in (offer(agent),))
