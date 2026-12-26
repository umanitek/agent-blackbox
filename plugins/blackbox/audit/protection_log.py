"""The protection log: a hash-chained, append-only record of what Blackbox's protection refused, and of each time
the person switched it off or on, or switched between Audit and Block.

Each entry carries the hash of the one before it, so an entry edited, removed or put in between
breaks the chain; a head kept beside the log (the sequence and hash of the newest entry, written on
every append) shows a log rolled back to an older copy (``rewound``) or replaced with another one of
the same length (``drift``). Blackbox checks it itself (:func:`verify`), and an organisation's
add-on can send :func:`head` elsewhere, where a head that went BACK shows what a local check can not:
someone who rewrote both the log and the head.

A confirmed change that stops protecting the agents added later is an entry too:
``{"kind": "setting", "what": "new-agents-off", "agent": "person"}`` (:func:`noting_new_agents`, BB-288).

So is each agent switched off by ``blackbox detach``: ``{"kind": "agent-off", "what": "hermes" | "openclaw", "agent":
"person"`` (they said yes at the terminal) ``| "yes-option"`` (``--yes``: nobody was asked)``, "via": "terminal"}``
(:func:`note_detached`).

Entries hold no prompt, command, path or file content: a kind (``tamper``), a category, the agent's
catalogue id and a time (the details stay in the audit log, which is redacted and size-capped).
A switch is ``{"kind": "protection", "what": "stopped" | "started", "agent": <who: "person" for a
confirmed Stop, else where the start came from>}``. A mode switch is ``{"kind": "mode", "what": "audit" | "block",
"agent": <who: "person", who confirmed it, or "owner": sent with the owner's key, nothing to confirm>, "via": <what it
came through: "dashboard", "engine" or "hermes-desktop">}``. Only a switch Blackbox saves is written: one made by editing
``config.yaml`` by hand, by an installer run with a mode, or with ``BLACKBOX_MODE`` is not.

File shape (``$BLACKBOX_HOME/protection-log.jsonl``, one JSON object per line)::

    {"seq": 7, "at": 1795000000.0, "kind": "tamper", "what": "self-protection", "agent": "codex",
     "prev": "<hash of entry 6>", "hash": "<sha256 of this entry without its hash>"}

The log keeps its newest :data:`MAX_ENTRIES`; a trim records the entry before the oldest kept one in
the head file (``base``), so the check still starts from a known link. Both files are places
self-protection guards.

Usage::

    protection_log.append("tamper", "self-protection", agent="codex")
    protection_log.head()     # LogHead(seq=7, hash="…", state="ok", first_bad=0)
    protection_log.verify()   # the same: the head of the log as it is, and the result of the check
    protection_log.stop_protection()               # the person's CONFIRMED Stop, written down
    protection_log.start_protection("terminal")    # protection on again, written down
    with protection_log.mode_switch("dashboard"):  # around a save that may switch the mode: written when it did
        settings.write_settings(payload)
    protection_log.switches(since)                 # those entries, oldest first
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..kernel import constants, protection_stop
from ..kernel.bounded_files import (
    atomic_write,
    file_lock,
    read_json_object,
    read_small_text,
    write_json_object,
)
from ..kernel.config import Mode, load_blackbox_config

logger = logging.getLogger(__name__)

GENESIS = "0" * 64
#: Entries kept; an older one is dropped from the front, its link kept as the base.
MAX_ENTRIES = 5000
#: The largest log read (an entry is about 200 bytes); past this the log counts as broken.
MAX_BYTES = 4 * 1024 * 1024
MAX_FIELD_CHARS = 64
LOCK_TIMEOUT_S = 2.0
#: How often an unlocked check reads the log and its head again before it believes a mismatch.
_READS = 3
OK, BROKEN, REWOUND, DRIFT, EMPTY = "ok", "broken", "rewound", "drift", "empty"
#: Who a change the person confirmed is by.
PERSON = "person"
#: Protection switched off or on: the entry's kind and its two words.
SWITCH_KIND, STOPPED, STARTED = "protection", "stopped", "started"
#: A person's confirmed "do not protect the agents added later": the entry's kind, and what.
SETTING_KIND, NEW_AGENTS_OFF = "setting", "new-agents-off"
#: An agent switched off by ``blackbox detach``: the entry's kind, and who when ``--yes`` answered for the person.
AGENT_OFF_KIND, YES_OPTION = "agent-off", "yes-option"
#: The mode switched: the entry's kind, and who a switch nobody had to confirm is by (whoever holds the owner's key).
MODE_KIND, OWNER = "mode", "owner"


@dataclass(frozen=True)
class LogHead:
    """Where the log ends and what the check found.

    *state*: ``ok``; ``broken`` (an entry does not link to the one before, or does not match its
    hash — *first_bad* is its sequence); ``rewound`` (the log ends before the head written last);
    ``drift`` (it ends at the same place with another hash); ``empty`` (nothing logged yet).
    """

    seq: int
    hash: str
    state: str
    first_bad: int = 0


def _log() -> Path:
    return constants.blackbox_home() / "protection-log.jsonl"


def _head_file() -> Path:
    return constants.blackbox_home() / "protection-log.head.json"


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _entries() -> list[Any] | None:
    """Every line, parsed (a line that is not JSON is kept as None); None when the log is there but
    can not be read as one (too big, a link put in its place, not a file)."""
    text = read_small_text(str(_log()), MAX_BYTES, nofollow=True)
    if text is None:
        return None if _log().is_symlink() or _log().exists() else []
    out: list[Any] = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append(None)
    return out


def _check(entries: list[Any], base: dict[str, Any]) -> LogHead:
    """Walk the chain from *base* (seq, hash of the entry before the first kept one)."""
    seq, previous = int(base.get("seq") or 0), str(base.get("hash") or GENESIS)
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("seq") != seq + 1 or entry.get("prev") != previous \
                or entry.get("hash") != _digest(entry):
            return LogHead(seq=seq, hash=previous, state=BROKEN, first_bad=seq + 1)
        seq, previous = entry["seq"], entry["hash"]
    return LogHead(seq=seq, hash=previous, state=OK if entries else EMPTY)


def _judged(entries: list[Any] | None, saved: dict[str, Any]) -> LogHead:
    """What one reading of the log (*entries*) and of the head written last (*saved*) shows."""
    if entries is None:
        return LogHead(seq=int(saved.get("seq") or 0), hash=str(saved.get("hash") or ""), state=BROKEN, first_bad=0)
    found = _check(entries, saved.get("base") or {})
    if found.state == BROKEN:
        return found
    written = int(saved.get("seq") or 0)
    if found.seq < written:
        return LogHead(seq=found.seq, hash=found.hash, state=REWOUND)
    if written and found.seq == written and found.hash != saved.get("hash"):
        return LogHead(seq=found.seq, hash=found.hash, state=DRIFT)
    return found


def verify() -> LogHead:
    """Check the whole log against itself and against the head written last.

    The log and its head are two files an append writes one after the other, so they are read
    under the append's own lock. WHY (BB-015): read without it, a check that fell between the two
    writes saw the new log with the old head (or the reverse) and called an intact log ``rewound``
    or ``broken`` — a false tamper alarm on a busy machine. When the lock can not be had in time,
    the two files are read until the head is the same before and after the log (:data:`_READS`)."""
    with file_lock(_log().with_suffix(".lock"), timeout_s=LOCK_TIMEOUT_S) as held:
        if held:
            return _judged(_entries(), read_json_object(_head_file()) or {})
    found = LogHead(seq=0, hash="", state=BROKEN)
    for _attempt in range(_READS):
        before = read_json_object(_head_file()) or {}
        entries = _entries()
        saved = read_json_object(_head_file()) or {}
        found = _judged(entries, saved)
        if before == saved and found.state in (OK, EMPTY):
            break
    return found


def head() -> LogHead:
    """The log's head and the result of the check (the same as :func:`verify`)."""
    return verify()


def append(kind: str, what: str, *, agent: str = "", via: str = "") -> LogHead:
    """Add one entry (*via*: what a switch came through; left out when "") and move the head. Raises ``OSError`` when the log can not be written (the
    caller, on a hook's path, is fail-open). A log that no longer checks is NOT repaired: the new
    entry links to its last good one, and the break stays visible."""
    with file_lock(_log().with_suffix(".lock"), timeout_s=LOCK_TIMEOUT_S) as held:
        if not held:   # two unlocked appends would each link to the same entry and break the chain themselves
            raise OSError("the protection log is busy; this entry was not added")
        entries = _entries()
        if entries is None:   # never replaced by a fresh log: that would hide what was done to it
            raise OSError("the protection log can not be read; it is left as it is")
        saved = read_json_object(_head_file()) or {}
        last = _check(entries, saved.get("base") or {})
        entry: dict[str, Any] = {"seq": last.seq + 1, "at": round(time.time(), 3), "kind": kind[:MAX_FIELD_CHARS],
                                 "what": what[:MAX_FIELD_CHARS], "agent": agent[:MAX_FIELD_CHARS], "prev": last.hash,
                                 **({"via": via[:MAX_FIELD_CHARS]} if via else {})}
        entry["hash"] = _digest(entry)
        kept = [e for e in entries if isinstance(e, dict)][-(MAX_ENTRIES - 1):] if last.state != BROKEN else entries
        base = saved.get("base") or {}
        if len(kept) < len(entries) and last.state != BROKEN:
            dropped = entries[len(entries) - len(kept) - 1]
            base = {"seq": dropped["seq"], "hash": dropped["hash"]}
        lines = [json.dumps(e, sort_keys=True) if e is not None else "" for e in kept] + [json.dumps(entry, sort_keys=True)]
        atomic_write(_log(), "\n".join(lines) + "\n", mode=0o600)
        write_json_object(_head_file(), {"seq": entry["seq"], "hash": entry["hash"], "base": base},
                          what="Blackbox's protection log head")
    return LogHead(seq=entry["seq"], hash=entry["hash"], state=OK if last.state in (OK, EMPTY) else last.state,
                   first_bad=last.first_bad)


@contextmanager
def noting_new_agents() -> Iterator[None]:
    """Around the save of a settings change the approval gate let through: when it turned ``auto_attach`` off, that is
    written down. WHY after the save and never raising: a log that can not be written must not undo or refuse what the
    person confirmed."""
    was = load_blackbox_config().auto_attach
    yield
    if was and not load_blackbox_config().auto_attach:
        try:
            append(SETTING_KIND, NEW_AGENTS_OFF, agent=PERSON)
        except OSError as exc:
            logger.warning("blackbox: new agents are no longer protected automatically, but that could not enter the "
                           "protection log: %s", exc)


def note_detached(kinds: Iterable[str], *, asked: bool) -> None:
    """One entry per agent ``blackbox detach`` switched off (*kinds*: ``hermes`` | ``openclaw``); *asked*: the person said
    yes, not ``--yes``. After the detach and never raising, as :func:`noting_new_agents`."""
    for kind in kinds:
        try:
            append(AGENT_OFF_KIND, kind, agent=PERSON if asked else YES_OPTION, via="terminal")
        except OSError as exc:
            logger.warning("blackbox: %s was detached, but that could not enter the protection log: %s", kind, exc)


def stop_protection() -> None:
    """The person's Stop, and its entry. Only after they confirmed it (every caller is behind the approval gate).
    A second Stop changes nothing, so the first one's time stands."""
    if not protection_stop.stopped():
        protection_stop.stop()
        _write_switch(STOPPED, PERSON)


def start_protection(by: str) -> None:
    """Protection on again, and its entry; *by*: where it came from (``dashboard``, ``engine``, ``terminal``)."""
    if protection_stop.start():
        _write_switch(STARTED, by)


def _write_switch(what: str, by: str) -> None:
    """WHY after the switch and never raising (BB-246): a log that can not be written must not keep
    protection off, nor refuse the person's own Stop."""
    try:
        append(SWITCH_KIND, what, agent=by)
    except OSError as exc:
        logger.warning("blackbox: protection was %s, but that could not enter the protection log: %s", what, exc)


@contextmanager
def mode_switch(via: str) -> Iterator[None]:
    """Around a save that may switch Audit and Block (BB-357): an entry when the mode in force changed, also when the save
    raised after it. *via*: what it came through. A switch to Audit is the PERSON's: every caller's save is behind the
    approval gate, which lets one through only once they confirmed it. Never raises itself, as :func:`_write_switch`."""
    before = load_blackbox_config().mode
    try:
        yield
    finally:
        now = load_blackbox_config().mode
        if now != before:
            try:
                append(MODE_KIND, now, agent=PERSON if now == Mode.AUDIT.value else OWNER, via=via)
            except OSError as exc:
                logger.warning("blackbox: the mode is now %s, but that could not enter the protection log: %s", now, exc)


def switches(since: float = 0.0) -> list[dict[str, Any]]:
    """The entries of protection switched off or on from *since* on, oldest first."""
    return [entry for entry in _entries() or () if isinstance(entry, dict) and entry.get("kind") == SWITCH_KIND
            and isinstance(entry.get("at"), (int, float)) and entry["at"] >= since]


def stamp() -> tuple[int, int]:
    """Changes with every entry: a poll reads the log again only when this did."""
    try:
        found = _log().stat()
    except OSError:
        return (0, 0)
    return (found.st_mtime_ns, found.st_size)
