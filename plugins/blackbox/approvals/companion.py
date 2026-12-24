"""The companion app held to the program the person confirmed: its own certificate, pinned at the first pairing (DEC-317).

A key alone does not say which program sends it: the dashboard's token is handed to any loopback client, so a
program that saw the person's password prompt once could pair its own key or answer with a stolen one. So on a
system that can read a signature's certificates (macOS, :data:`kernel.code_signing.pinned.SUPPORTED`), the program
behind the first pairing the person confirmed is pinned — its bundle identifier and its leaf certificate — and
every later pairing and every answer must come from a program that still holds that pin:

* the first pairing, once the person confirmed it, pins the program that sends it (none could be read: refused);
* after a restart (no key in force) the same pinned app pairs again without asking the person (DEC-316); while a
  key is in force, a fresh key of its own pairs only with that key's proof or once the person confirmed it;
* any other certificate (a re-signed build with a new key) is a new identity, and so is any other app: its pairing
  is held for the person as "replace your paired app X with Y", and the pin changes only once they confirm it —
  never silently. While the pinned app's own pairing waits or is done it is contested: one password prompt can not
  tell the person's app from a program asking beside it;
* a later key or an answer from any other program, or one that could not be checked, is refused and raised
  through :attr:`CompanionPin.alarm` (the dashboard records it HIGH).

Elsewhere nothing is pinned and :class:`Caller` says so (``enforced`` False): the key's proof, or the person's
confirmation, decides; a caller that is no program at all (an agent's, or one whose parents could not be read) is
never held a pairing to confirm. The Linux identity (a root-held path and hash) is its own step.

The pin lives in ``$BLACKBOX_HOME/companion-app.json`` (0600, written whole by rename), among Blackbox's own
protected files, so an agent can not write its program into it.

Pattern: **Strategy** — :class:`CompanionPin` is how the store reads and checks a caller; tests give the store a
fake one.

Usage::

    pins = CompanionPin()
    caller = pins.caller("/Applications/Companion.app/Contents/MacOS/Companion")
    caller.enforced, caller.identity, caller.holds   # True, PinnedApp(...), True / False / None
    pins.save(caller.identity)                        # only for a first pairing the person confirmed
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Optional

from ..kernel import code_signing

logger = logging.getLogger(__name__)

#: The pin's file, in Blackbox's home.
FILE = "companion-app.json"
#: The largest pin file read.
MAX_FILE_BYTES = 4096
_HEX = {"leaf_sha256": re.compile(r"[0-9a-f]{64}"), "leaf_sha1": re.compile(r"[0-9a-f]{40}")}
#: What the pinned app is told when its build lacks the hardened runtime (:attr:`Caller.outdated`): the person's next
#: step, in plain words. The app's own update check says the same (the 1.10 release notes).
UPDATE_THE_APP = ("Update the companion app: this copy was built without macOS's hardened runtime, which Blackbox now "
                  "requires before it trusts the app's answers. Install the latest version, then pair it again.")
#: ``alarm(program, why)``: a program that is not the pinned app tried to pair or answer.
Alarm = Callable[[str, str], None]


@dataclass(frozen=True)
class Caller:
    """What is known of the program that sent a pairing or an answer.

    ``enforced`` False: this system pins nothing, and the key's proof alone decides. Otherwise ``identity`` is
    the program's identity as it is signed now (None: none could be read), and ``holds`` whether it is the
    pinned app (None: nothing pinned, or it could not be checked — never trust)."""

    program: str
    enforced: bool
    identity: Optional[code_signing.pinned.PinnedApp] = None
    holds: Optional[bool] = None
    #: The pinned app itself, signed by an older build without the hardened runtime: refused with
    #: :data:`UPDATE_THE_APP`, never raised as another program (the 1.10 release's condition for the requirement).
    outdated: bool = False

    @property
    def held_as(self) -> str:
        """What a pairing held for this caller is bound to: its identifier and certificate ("" when none was read).
        Only a later caller with the same identity is pinned once the person confirms it (the security review, AO2)."""
        return bound_to(self.identity)

    @property
    def shown(self) -> str:
        """The app as the person is shown it in the pairing prompt ("" when nothing is pinned here)."""
        found = self.identity
        return f", app {found.identifier}, certificate {found.leaf_sha256[:16]}" if found else ""


def bound_to(identity: Optional[code_signing.pinned.PinnedApp]) -> str:
    """What a pairing held for *identity* is bound to (:attr:`Caller.held_as`; "" for None)."""
    return f"{identity.identifier}/{identity.leaf_sha256}" if identity else ""


def named(identity: code_signing.pinned.PinnedApp) -> str:
    """*identity* as the person reads it in a prompt: its identifier and the start of its certificate."""
    return f"{identity.identifier} (certificate {identity.leaf_sha256[:16]})"


def _log_alarm(program: str, why: str) -> None:
    logger.warning("companion app refused: %s (%s)", why, program[:512])


class CompanionPin:
    """Reads, keeps and checks the pinned companion app (the default :class:`Approvals` strategy)."""

    def __init__(self, home: Optional[Callable[[], Path]] = None) -> None:
        self._home = home
        #: Called for every refused program; the dashboard sets it to record the refusal HIGH.
        self.alarm: Alarm = _log_alarm

    def caller(self, program: Optional[str], pid: int = 0, started: Optional[float] = None,
               started_of: Optional[Callable[[int], Optional[float]]] = None) -> Caller:
        """Check the calling process against the pin: *program* its executable (None when it could not be told, or
        is an agent's), *pid* the process and *started* when it started, as *started_of* reads it.

        The RUNNING code is judged, by its pid, never only the file on disk: a file replaced after the app started,
        or a process running other code under the app's path, is not the app (the security review, AO1). The start
        time is read again afterwards: a pid that now holds another process makes nothing read count."""
        if not code_signing.pinned.SUPPORTED:
            return Caller(program or "", enforced=False)
        if not program or pid <= 0 or started is None or started_of is None:
            return Caller(program or "", enforced=True)
        running, saved = str(pid), self.saved()   # codesign reads a number as a process id
        identity = code_signing.pinned.pin_of(running)
        found = code_signing.pinned.verdict(running, saved) if saved else code_signing.pinned.UNKNOWN
        if started_of(pid) != started:
            return Caller(program, enforced=True)
        holds = True if found == code_signing.pinned.HOLDS else None if found == code_signing.pinned.UNKNOWN else False
        return Caller(program, True, identity, holds, outdated=found == code_signing.pinned.UNHARDENED)

    def saved(self) -> Optional[code_signing.pinned.PinnedApp]:
        """The pinned app, or None when none is pinned or its file can not be read whole (then the next first
        pairing asks the person again: an unreadable pin never trusts)."""
        from ..kernel.bounded_files import read_small_text
        text = read_small_text(str(self._path()), MAX_FILE_BYTES, nofollow=True)
        try:
            row = json.loads(text) if text else None
        except ValueError:
            return None
        if not isinstance(row, dict) or not code_signing.pinned.IDENTIFIER.fullmatch(str(row.get("identifier", ""))):
            return None
        if not all(isinstance(row.get(name), str) and shape.fullmatch(row[name]) for name, shape in _HEX.items()):
            return None
        return code_signing.pinned.PinnedApp(row["identifier"], row["leaf_sha256"], row["leaf_sha1"])

    def save(self, identity: code_signing.pinned.PinnedApp) -> None:
        """Pin *identity*: only for a first pairing the person confirmed."""
        from ..kernel.bounded_files import atomic_write
        atomic_write(self._path(), json.dumps(asdict(identity), sort_keys=True) + "\n", mode=0o600, durable=True)

    def _path(self) -> Path:
        if self._home is not None:
            return self._home() / FILE
        from ..kernel import constants
        return constants.blackbox_home() / FILE


__all__ = ["FILE", "UPDATE_THE_APP", "Alarm", "Caller", "CompanionPin", "bound_to", "named"]
