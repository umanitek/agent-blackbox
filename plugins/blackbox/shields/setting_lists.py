"""A shield setting's list, read item by item: one bad entry drops itself, never the whole list.

Independent review 2026-11-26, finding 5: each shield read its stored lists all-or-nothing, so one
invalid entry emptied a list while the shield still read "on" — ``protected: ['~/Taxes',
'Documents/x']`` protected nothing, one unknown agent id in ``sandboxed`` took every agent out of
the sandbox, a duplicate in Network Shield's ``protections`` turned the Threat Firewall off. A
stored list is now read with :func:`kept`: every entry the reader accepts stays (normalised, in
order, de-duplicated BEFORE the length cap), each dropped one is named by its position (never its
text — a protected path is the person's own), and the problems ride on the mode
(``ShieldMode.problems``) for the card to show. A settings WRITE stays strict (:func:`strict`:
refused with its sentence and nothing stored), over the same reading.

A save never changes an entry it was not asked to change — the ONE rule of every shield's lists
(:func:`saved_lists`, :func:`saved`): an entry that stays is written back exactly as it is stored, one
that could not be read is kept as it is, and a list the save does not name is not touched. Such an entry
goes only when the request says so by its text (:data:`REMOVE_UNREADABLE`).

Every entry a save keeps out of force is listed for the person by :func:`unreadable` (:class:`Unread`: its
option, its text exactly as stored — the one a removal names — and why), with the same rules the save
uses (:class:`StoredLists`); a save refused at a list's limit names them (:func:`full`).

Usage::

    found = kept(raw, canonical_item, MAX_PROTECTED, "file-shield.protected")
    found.values      # ("~/Taxes",)
    found.problems    # ("file-shield.protected[1] is not valid and is ignored",)
    strict(raw, canonical_item, MAX_PROTECTED)   # the values, or None when anything was dropped
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from ..kernel.display_safety import counted, named, show_hidden

#: Reads one stored entry: its normalised form, "" to skip it quietly (an empty line), None when invalid.
EntryReader = Callable[[Any], Optional[str]]


@dataclass(frozen=True)
class KeptList:
    """A stored list as read: *values* in force, *problems* one sentence per entry dropped."""

    values: tuple[str, ...] = ()
    problems: tuple[str, ...] = ()


def kept(raw: Any, read: EntryReader, limit: int, where: str) -> KeptList:
    """Every entry of *raw* that *read* accepts, de-duplicated, the first *limit* of them."""
    if not isinstance(raw, list):
        return KeptList(problems=(f"{where} is not a list and is ignored",))
    values: list[str] = []
    problems: list[str] = []
    for index, item in enumerate(raw):
        value = read(item)
        if value is None:
            problems.append(f"{where}[{index}] is not valid and is ignored")
        elif value:
            values.append(value)
    unique = tuple(dict.fromkeys(values))
    if len(unique) > limit:
        problems.append(f"{where}: only the first {limit} are used")
    return KeptList(unique[:limit], tuple(problems))


def strict(raw: Any, read: EntryReader, limit: int) -> Optional[tuple[str, ...]]:
    """The values of *raw* when every entry reads cleanly within *limit* (duplicates folded first); None otherwise."""
    found = kept(raw, read, limit, "")
    return None if found.problems else found.values


#: The limit of a list that picks from known choices: none of its own (it can hold each choice once).
EVERY_CHOICE = 10_000
#: In a shield's section to SAVE only, never stored: ``{option: [text, …]}``, the unreadable entries to take out.
REMOVE_UNREADABLE = "remove_unreadable"


@dataclass(frozen=True)
class ListRule:
    """How one list option is stored: *name* and *read* as :func:`saved` takes them (*name* None: the
    same), its *limit*, whether it *opens* something (an allow-list: see :func:`saved`), and *what* an
    entry must be, for the person ("a domain or IP address")."""

    read: EntryReader
    limit: int
    name: Optional[EntryReader] = None
    opens: bool = False
    what: str = ""

    def listed_by(self, raw: Any) -> Optional[str]:
        """The text stored entry *raw* is listed by ("" or None: it can not be read)."""
        return (self.name or self.read)(raw)


@dataclass(frozen=True)
class Unread:
    """A stored entry not in force: *option* is its list, *text* the entry exactly as a removal names it
    (:data:`REMOVE_UNREADABLE`), *why* it is out of force. ``as_json`` adds *shown*, the text for a person
    (every hidden character shown, a long one shortened) — a page shows that, and sends *text* back."""

    option: str
    text: str
    why: str

    @property
    def shown(self) -> str:
        return show_hidden(named(self.text))

    def as_json(self) -> dict[str, str]:
        return {"option": self.option, "text": self.text, "shown": self.shown, "why": self.why}


@dataclass(frozen=True)
class StoredLists:
    """A shield's lists as stored (*stored*: its config section) with the rules each is saved by: what
    Settings lists as out of force (:meth:`unreadable`) and how two spellings of one entry fold (:meth:`fold`)."""

    stored: Mapping[str, Any] = field(default_factory=dict)
    rules: Mapping[str, ListRule] = field(default_factory=dict)

    def unreadable(self) -> tuple[Unread, ...]:
        return tuple(entry for option, rule in self.rules.items() for entry in unreadable(option, self.stored.get(option), rule))

    def fold(self, option: str, values: Iterable[Any]) -> list[str]:
        """*values* each by the text the list *option* lists it by — the key its save matches on (``A.com`` and
        ``a.com`` alike) — never a place a reader resolves (a link and its target stay two entries); one it can
        not read, as written."""
        rule = self.rules.get(option)
        return [(rule.listed_by(value) if rule else None) or str(value).strip() for value in values]


class UnreadableSection(ValueError):
    """A shield's saved section is THERE but can not be read: the ``shields`` mapping or the shield's own section is
    not a mapping, or its ``enabled`` switch is neither true nor false. Never read as "absent": that would turn the
    shield's protection off (``shields.modes`` keeps enforcing its last good settings instead)."""


def saved_section(entry: Mapping[str, Any], shield_id: str) -> Optional[Mapping[str, Any]]:
    """*shield_id*'s section of the ``blackbox`` config *entry*; None when it is absent (the shield's defaults apply).
    Raises :class:`UnreadableSection` when it is there but can not be read."""
    shields = entry.get("shields")
    if shields is None:
        return None
    if not isinstance(shields, Mapping):
        raise UnreadableSection("the saved shields settings are not a mapping")
    section = shields.get(shield_id)
    if section is None:
        return None
    if not isinstance(section, Mapping):
        raise UnreadableSection(f"shields.{shield_id} is not a mapping")
    if section.get("enabled") is not None and not isinstance(section.get("enabled"), bool):
        raise UnreadableSection(f"shields.{shield_id}.enabled is neither true nor false")
    return section


def entry_text(raw: Any) -> str:
    """A stored entry as one text: itself when it is text, else its JSON (keys sorted) — what Settings shows and a
    removal (:data:`REMOVE_UNREADABLE`) names it by."""
    if isinstance(raw, str):
        return raw
    try:
        return json.dumps(raw, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):   # not JSON (YAML can store a date): its plain text
        return str(raw)


def _stored_rows(stored: Any) -> list[Any]:
    """The entries of a stored list (a text where a list belongs: one entry that is never in force)."""
    if isinstance(stored, str):
        return [[stored]]
    return stored if isinstance(stored, list) else [] if stored is None else [stored]


def _listed(rows: list[Any], rule: ListRule) -> tuple[list[Optional[str]], set[str]]:
    """Each row's listed text, and the texts in force: the first *limit* different ones."""
    texts = [rule.listed_by(raw) for raw in rows]
    return texts, set(list(dict.fromkeys(text for text in texts if text))[:rule.limit])


def unreadable(option: str, stored: Any, rule: ListRule) -> list[Unread]:
    """Every stored entry of list *option* a save keeps out of force (:func:`saved`), once each, in stored
    order: one the list can not read, and one past its limit (a second spelling of an entry in force is that entry)."""
    rows = _stored_rows(stored)
    texts, listed = _listed(rows, rule)
    out: dict[str, Unread] = {}
    for raw, text in zip(rows, texts):
        if text in listed:
            continue
        why = (f"past the limit of {rule.limit}" if text else f"can not be read as {rule.what}" if rule.what
               else "can not be read")
        out.setdefault(entry_text(raw), Unread(option, entry_text(raw), why))
    return list(out.values())


def _asked(chosen: list[Any], listed: set[str], read: EntryReader) -> Optional[list[str]]:
    """The entries *chosen* asks for, each by the text it is listed by, once; None when one can not be read."""
    wanted: dict[str, None] = {}
    for item in chosen:
        text: Optional[str] = str(item or "").strip()
        if text not in listed:
            text = read(item)
        if text is None:
            return None
        if text:
            wanted[text] = None
    return list(wanted)


def asked_wrongly(chosen: Any, stored: Any, rule: ListRule) -> bool:
    """Whether a save of *chosen* that :func:`saved` refused was refused for itself (not a list, an entry the
    list can not read, more entries than its limit), not for the room the stored entries leave."""
    if not isinstance(chosen, list):
        return True
    asked = _asked(chosen, _listed(_stored_rows(stored), rule)[1], rule.read)
    return asked is None or len(asked) > rule.limit


def full(where: str, limit: int, out_of_force: Sequence[Unread]) -> str:
    """The refusal of a save at list *where*'s limit: which stored entries to remove to make room."""
    if not out_of_force:
        return f"{where} holds at most {limit}: remove one first"
    return (f"{where} is full ({limit}), counting the stored entries out of force: remove one of them first "
            f"(Settings shows each with a Remove button): {counted(entry.shown for entry in out_of_force)}")


def removals(raw: Mapping[str, Any]) -> dict[str, list[str]]:
    """The unreadable entries a request takes out on purpose, per option ({} when none)."""
    asked = raw.get(REMOVE_UNREADABLE)
    return {str(option): [str(text) for text in texts] for option, texts in (asked.items() if isinstance(asked, Mapping) else ())
            if isinstance(texts, list)}


def saved_lists(raw: Mapping[str, Any], chosen: Mapping[str, Any], stored: Mapping[str, Any], shown: Mapping[str, Any],
                rules: Mapping[str, ListRule]) -> dict[str, Optional[list[Any]]]:
    """What to write for each list option of *rules* that the request *raw* names: its entry in *chosen*
    (or, when only an unreadable entry is taken out, the list as *shown*) over the *stored* section. None:
    refused. An option the request does not name is left out, so its stored list stays."""
    gone = removals(raw)
    return {key: saved(chosen.get(key, list(shown.get(key, ()))), stored.get(key), rule.name or rule.read, rule.read, rule.limit,
                       opens=rule.opens, gone=gone.get(key, ()))
            for key, rule in rules.items() if key in chosen or key in gone}


def saved(chosen: Any, stored: Any, name: EntryReader, read: EntryReader, limit: int, *, opens: bool = False,
          gone: Sequence[str] = ()) -> Optional[list[Any]]:
    """The list to write for the request *chosen* over the *stored* one; None when *chosen* is refused.

    *name* gives the text a stored entry is listed (and asked for) by — "" or None: it is not listed, so
    no request can mean it and it is kept. An entry of *chosen* with a listed name is that stored entry,
    as stored; any other is new and read by *read*. A listed entry *chosen* leaves out is removed; an
    unlisted one only when *gone* has its text. Everything stored keeps its order and new entries come
    last, so none is pushed past the limit: a new entry that does not fit beside all that is stored is
    refused. Where the list *opens* something, so is a save that would bring one past it into force."""
    if not isinstance(chosen, list):
        return None
    rule = ListRule(read, limit, name)
    stored_rows = _stored_rows(stored)
    texts, listed = _listed(stored_rows, rule)
    rows = list(zip(stored_rows, texts))
    asked = _asked(chosen, listed, read)
    if asked is None:
        return None
    wanted = dict.fromkeys(asked, True)   # the text of each entry asked for: whether it is still to be written
    out: list[Any] = []
    past_limit = False
    for raw, text in rows:
        if text in listed:
            out += [raw] if wanted.get(text) else []   # as stored, once; left out: removed
            wanted.update({text: False} if text in wanted else {})
        elif entry_text(raw) not in gone:
            out.append(raw)
            past_limit = past_limit or bool(text)
    new = [text for text, to_write in wanted.items() if to_write]
    if len(wanted) > limit or (new and len(out) + len(new) > limit) or (opens and past_limit and len(wanted) < limit):
        return None
    return [*out, *new]


__all__ = ["EVERY_CHOICE", "REMOVE_UNREADABLE", "EntryReader", "KeptList", "ListRule", "StoredLists", "Unread", "asked_wrongly", "full", "kept", "removals", "saved",
           "saved_lists", "strict", "unreadable"]
