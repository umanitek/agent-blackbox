"""Blackbox's own keys: protected paths built in, refused in every mode (Blackbox's protection).

The rest of self-protection (:mod:`.guard_settings`) lets an agent read Blackbox and refuses only
a change. Some of what Blackbox keeps is a key, and reading it is the harm: the key that signs the
system protection helper's plans and reports, Blackbox's reporter and curator keys, and its DKG
node's keystore, wallets and API token. An agent holding one can make Blackbox's records say
what it likes.

These are protected paths like the person's own list, judged by the same one mechanism
(:func:`.protected.touches`: every tool, every shell reader, copier and archiver, code, other
tools' arguments, and every spelling resolved to the canonical path) — with two differences:
they are built in (the person cannot drop them from a list) and a finding refuses in every mode.

* :func:`builtin_patterns` — the helper's key folder (``kernel.system_helper.user_key_folder``),
  the key files in Blackbox's data folders (:data:`KEY_FILES`), each key file Blackbox keeps in its home by
  its own path (``kernel.key_files.IN_HOME``), Hermes' old copies of its config (``key_files.CONFIG_BACKUPS``), the Set up click's single-use ticket for setup's root step
  (``kernel.root_ticket``, DEC-355), and the agent records folder: every agent's timeline with the prompt text the
  person kept, the event log, the findings and activity logs, the rule map and the notifications feed
  (``kernel.protected_defaults.CLOSED_RECORDS`` and ``CLOSED_RECORD_PATTERNS``: no agent reads another's; the
  dashboard and the engine read them, outside the sandbox), and every node home whole (``kernel.config.node_homes``:
  its store is the whole rule map). The rest of Blackbox's home (its settings, the engine's discovery record) stays
  readable.
* :func:`reads_a_secret` — the evidence when a call reaches one, else ``""``: by the path a call
  names, and by a key file's name in the code an interpreter runs (:data:`_IN_PIECES`).

The code check is a reading of text: a script that makes a key file's name some other way at run time
(characters joined from a list, a decoded string) is not seen. For an agent in the sandbox the operating
system denies the read itself (``shields.files.sandbox`` reads :func:`builtin_patterns`); a hooks-only
agent has the hooks alone.

A whole-folder read of a folder holding one (``tar czf x.tgz ~/.hermes``, ``grep -r BEGIN ~``) is
a read of the key; a ``find -name '*.md' -exec …`` is not.

Usage::

    reads_a_secret("terminal", {"command": "xxd ~/Library/Application\\\\ Support/Blackbox/helper/plan.key"})
    # -> "a read of Blackbox's keys"
"""

from __future__ import annotations

import os
import re
from typing import Any

from ..command_line import heredocs
from ...kernel import config, constants, key_files, protected_defaults, root_ticket, system_helper
from . import guard_places, protected

EVIDENCE = "a read of Blackbox's keys"
#: The refusal's title and what the agent can do instead. WHY (2026-11-21): a whole-folder read
#: (``tar czf x.tgz ~/.hermes``, ``grep -rn mode ~/.hermes/``) was refused as "Change to Blackbox's
#: own settings" — true of nothing it did — and the agent could not tell what to leave out.
#: DECISION: the advice names only forms the guard allows. An ``--exclude`` is NOT honoured: tar,
#: grep, rsync and zip each read exclude patterns differently, and one mis-read pattern would hand a
#: key over — so a folder that holds a key is never read whole, whatever is excluded.
TITLE = "Would read Blackbox's key files"
ADVICE = ("Blackbox's key files sign its records and the system protection helper's plans, so no agent may read "
          "them, even inside a whole-folder archive or search. Name only the files you need instead "
          "(e.g. ~/.hermes/config.yaml), or archive/search a folder that does not hold Blackbox's keys.")
#: The key files in Blackbox's data folders: the reporter and curator keys (``.pem``), and the
#: node's keystore, wallets and API token (the names setup/uninstall backs up as NODE_KEY_FILES).
#: ``auth*.token``: every node token, as the installer reads them (auth.token and auth*.token; FIX-0893).
KEY_FILES = ("*.pem", "*.key", "*.p12", "agent-keystore.json", "wallets.json", "wallets.key", "auth*.token")
#: The longest run of quotes, pluses, commas and spaces between two words of a key file's name in code
#: (``'dashboard-change' + '.key'``): bounded, so the pattern stays linear in the text it reads.
_GAP = 7


def _spelled_in_code(name: str) -> str:
    """*name* as code may spell it in pieces: its words in order, each pair joined by a short run that holds one of
    the name's own separators (``-``, ``_``, ``.``), so ``"dashboard-" + "change.key"`` and ``os.path.join(h,
    "dashboard-change.key")`` match and ``"dashboard viewer"`` does not. A name whose stem ends in ``key``
    (``reporter_key.pem``) keeps its extension: ``reporter_key`` alone is an ordinary variable; any other is matched
    by its stem, so a script that adds the extension from a variable is still seen."""
    stem = name.rpartition(".")[0] or name   # only the last extension: ``root_a.enc.pem`` is ``root_a.enc``
    words = [word for word in re.split(r"[-_.]", stem if not stem.lower().endswith("key") else name) if word]
    gap = rf"[\W_]{{0,{_GAP}}}[-_.][\W_]{{0,{_GAP}}}"
    return gap.join(re.escape(word) for word in words)


#: Code that names one of the keys in pieces (``"Application Support", "Blackbox", "helper"``, ``p + "/dashboard-change.key"``)
#: — the paths code builds piece by piece are not seen by the path reading. Every key file in Blackbox's home is
#: named from ``kernel.key_files`` (the one list its writers read, LES-137).
_IN_PIECES = re.compile("|".join((
    r"plan\.key|Blackbox\W{1,8}helper|(?:reporter|curator)_key\.pem|agent-keystore\.json|wallets\.key",
    *dict.fromkeys(_spelled_in_code(relative.rpartition("/")[2]) for relative in key_files.IN_HOME))), re.IGNORECASE)


def builtin_patterns() -> tuple[str, ...]:
    """The built-in protected paths, as patterns :func:`.protected.touches` reads (worked out again
    when the home folders change, at most every few seconds — the rule runs on every tool call). The helper's key folders
    are on the stamps, with no keep: one the first Set up makes is protected from the next call on."""
    key_folders = tuple(str(folder) for folder in system_helper.user_key_folders())
    return (*_KEY_FOLDERS.get((guard_places._machine(), key_folders)), *_PATTERNS.get(guard_places._machine()))


def _existing_key_folders(seen) -> tuple[str, ...]:
    """The helper's key folders that exist, each lookup on *seen*'s stamps. Only folders that exist: a Mac with no
    helper has no key to keep, and archiving its ``Application Support`` must not be refused for a key that is not there.
    WHY stamped (review of BB-147): with a 5 s keep, the plan-key folder a first Set up made was open that long."""
    found = []
    for folder in (str(folder) for folder in system_helper.user_key_folders()):
        seen.folder(folder)
        if os.path.isdir(folder):
            found.append(folder)
    return tuple(found)


def _read_patterns() -> tuple[str, ...]:
    """The rest of the built-in patterns: the agent records folders (always: they live in Blackbox's own home and must
    be closed before the first record), every node home whole (``config.node_homes()``), the ticket, the key files in Blackbox's data folders and its home."""
    home = str(constants.blackbox_home())
    folders = (home, *config.node_homes())
    ticket = root_ticket.ticket_file()   # the Set up click's (DEC-355): holding it is the click; taken, it is renamed
    # WHY each key file by its own path too: the sandbox reads a ``*`` as one folder, so ``<home>/*.pem`` did not
    # deny the curator node's keys in ``curate/`` (the security review); a named file needs no folder to exist yet.
    own_keys = [os.path.join(home, *relative.split("/")) for relative in key_files.IN_HOME] if os.path.isdir(home) else []
    # Other agents' records, events and logs (sweep 10, E1, the logs), listed WHETHER OR NOT the folder exists yet (review CI1): a first
    # session can start before the first record is written, and its profile must already deny the folder made after it.
    records = [str(constants.blackbox_home().joinpath(*parts))
               for parts in (*protected_defaults.CLOSED_RECORDS, *protected_defaults.CLOSED_RECORD_PATTERNS)]
    # Every node home, whole (re-check R2): its store is the whole rule map, which DEC-387 closes as ruleset.json; the
    # node runs from its login service, outside every sandbox. Listed whether or not it exists, as the records are.
    return (*records, *config.node_homes(), str(constants.hermes_root().joinpath(*key_files.CONFIG_BACKUPS)), str(ticket), str(ticket.with_name("root-ticket.taken-*.json")),
            *(os.path.join(folder, name) for folder in dict.fromkeys(folders) if os.path.isdir(folder) for name in KEY_FILES),
            *own_keys)


_PATTERNS = guard_places.Kept(_read_patterns)
_KEY_FOLDERS = guard_places.Stamped(_existing_key_folders)


def _code_of(tool: str, args: Any) -> list[str]:
    """The code a call runs: a code tool's code, and the code a shell hands to an interpreter."""
    if not isinstance(args, dict):
        return []
    if tool in protected.CODE_TOOLS and isinstance(args.get("code"), str):
        return [args["code"]]
    command = next((value for key, value in args.items() if key in ("command", "cmd") and isinstance(value, str)), "")
    from .guard_settings import _inline_code   # the one reader of ``-c`` code on a command line
    return [*(_inline_code(command) if command else []), *(found.body for found in heredocs.interpreted(command))]


def reads_a_secret(tool_name: str, args: Any) -> str:
    """The evidence when an agent's call would read one of Blackbox's keys — whatever the tool —
    else ``""``."""
    tool = (tool_name or "").strip().lower()
    if protected.touches(tool_name, args, builtin_patterns(), whole=True, first_only=True):
        return EVIDENCE
    return EVIDENCE if any(_IN_PIECES.search(code) for code in _code_of(tool, args)) else ""
