"""``blackbox approve`` — confirm held changes from the person's own terminal (KI-659, design F9).

For a machine where the system draws no password dialog (a Linux server without pkexec) and no
companion app is paired: lists what is waiting, asks yes / no on the terminal itself
(``/dev/tty`` — never a pipe, so a script or an agent can not answer), and proves each yes with
the person's sudo password (:mod:`.terminal`: ``sudo -k`` then ``sudo`` writes the dashboard's
one-time challenge where only root can). A reason can quote text an agent chose (a path, a host), so
it is shown through ``kernel.display_safety.show_hidden``: on its one line, nothing hidden. Exit 0 when every yes was approved, 1 otherwise,
2 when there is no terminal.

Usage::

    blackbox approve
"""

from __future__ import annotations

import argparse
import io
import subprocess
from typing import Any, Callable, TextIO

from ..kernel import admin_prompt
from ..kernel.display_safety import show_hidden
from . import system_prompt, terminal

TIMEOUT_SECONDS = 10
#: How long the person has to type their sudo password.
SUDO_SECONDS = 180
Run = Callable[[list[str], TextIO], int]


def _sudo(argv: list[str], tty: TextIO) -> int:
    """*argv* through the system's own sudo (``kernel.admin_prompt.system_sudo``, never one found on PATH); 1, nothing
    proved, when this machine has none or the password does not come in time."""
    sudo = admin_prompt.system_sudo()
    if not sudo:
        return 1
    try:
        return subprocess.run([sudo, *argv], stdin=tty, timeout=SUDO_SECONDS, check=False).returncode
    except subprocess.TimeoutExpired:
        return 1   # no password in time: nothing proved


def approve(engine: Any, tty: TextIO, run: Run = _sudo) -> int:
    """Ask about each held change on *tty* and prove each yes through sudo. *engine* is the engine SDK's ``approvals``
    namespace (``bb.approvals`` of an owner client; tests pass a fake); *run* runs sudo (tests pass a fake)."""
    from ..kernel import bundled_sdk
    errors = bundled_sdk.client().errors
    waiting = list(engine.waiting().items)
    if not waiting:
        print("Nothing is waiting for your confirmation.", file=tty)
        return 0
    failed = 0
    for held in waiting:
        reasons = [str(reason) for reason in held.reasons]
        if not system_prompt.fits(reasons):
            failed += 1
            print(system_prompt.TOO_LONG, file=tty)
            continue
        print("Turn protection DOWN: " + "; ".join(show_hidden(reason, limit=len(reason)) for reason in reasons), file=tty)
        print("Approve this change? Only if YOU asked for it. [y/N] ", end="", file=tty, flush=True)
        if tty.readline().strip().lower() not in ("y", "yes"):
            print("Left as it is: protection stays on.", file=tty)
            continue
        request_id = str(held.id)
        try:
            challenge = engine.challenge(request_id) if terminal.REQUEST_ID.fullmatch(request_id) else None
        except errors.BlackboxError as refused:
            challenge, why = None, refused.message
        else:
            why = "the request is not one Blackbox holds"
        if challenge is None:
            failed += 1
            print(f"Not confirmed: {show_hidden(why)}.", file=tty)
            continue
        # WHY the folder is this command's own constant, not the engine's answer: root runs it.
        folder = str(terminal.ROOT_FOLDER)
        run(["-k"], tty)   # sudo asks for the password again, whatever this terminal had cached
        wrote = run(["/bin/sh", "-c", terminal.WRITE_PROOF, "sh", folder, request_id, challenge.nonce], tty) == 0
        ok = wrote and _confirmed(engine, request_id, errors)
        run(["-n", "/bin/sh", "-c", terminal.REMOVE_PROOF, "sh", folder, request_id], tty)
        run(["-k"], tty)
        failed += not ok
        print("Approved: the change is applied when it is sent again." if ok else "Not confirmed: protection stays on.", file=tty)
    return 1 if failed else 0


def _confirmed(engine: Any, request_id: str, errors: Any) -> bool:
    try:
        return engine.confirm(request_id).state == "approved"
    except errors.BlackboxError:
        return False


#: The person's own terminal: never a pipe, so a script or an agent can not answer.
TERMINAL = "/dev/tty"


def open_terminal(path: str = TERMINAL) -> TextIO:
    """*path* open for reading AND writing as text, with a real descriptor (sudo reads the password
    from it). WHY not ``open(path, "r+")``: Python's text read-write mode needs a SEEKABLE file and
    a terminal is not one — it raised "File or stream is not seekable" on every terminal, so
    ``blackbox approve`` always said it had none (KI-673, Linux round L2). An unbuffered binary
    handle under a text wrapper reads a line as the terminal hands it over and writes at once.
    Raises OSError when there is no terminal."""
    raw = open(path, "r+b", buffering=0)   # the caller closes the wrapper, and with it this handle
    return io.TextIOWrapper(raw, encoding="utf-8", errors="replace", line_buffering=True, write_through=True)


def cmd_approve(_args: argparse.Namespace) -> int:
    try:
        tty = open_terminal()
    except OSError:
        print("blackbox approve needs your own terminal (it asks you there, and sudo asks for your password).")
        return 2
    with tty:
        bb = _owner_client(tty)
        return confirm_held(bb, tty) if bb is not None else 1


def confirm_held(bb: Any, tty: TextIO) -> int:
    """Confirm a change the engine holds: :func:`approve` over *bb*'s ``approvals`` (an owner client). 0 when approved."""
    return approve(bb.approvals, tty, run=_sudo)


#: How long a confirmed change is waited for before it is sent again (the approval is already given by then).
CONFIRMED_WAIT_SECONDS = 30.0


def held_change(bb: Any, tty: TextIO, send: Callable[[], Any], *, asking: str, declined: str, not_done: str,
                confirm: Callable[[Any, TextIO], int] = confirm_held) -> Any:
    """Send a change that may be held for the person (*send*: one engine SDK call answering a ``Change``); when held,
    say *asking*, have the person confirm it (*confirm*: ``blackbox approve`` here), then send it again — it applies
    once. The applied value, or None after saying why on *tty* (*declined* when the person did not confirm;
    ``<not_done>: <the engine's words>.`` when the engine refused)."""
    from ..kernel import bundled_sdk
    errors = bundled_sdk.client().errors
    try:
        change = send()
        if not change.applied:
            print(asking, file=tty, flush=True)
            # WHY the engine is asked: approve() answers 0 when the person said no (no is not a failure), so only the
            # engine's state of THIS held change tells it was approved.
            if confirm(bb, tty) != 0 or bb.approvals.get(change.approval.id).state != "approved":
                print(declined, file=tty)
                return None
            change = change.wait(timeout=CONFIRMED_WAIT_SECONDS)
    except errors.BlackboxError as refused:
        print(f"{not_done}: {show_hidden(refused.message)}.", file=tty)
        return None
    return change.value


#: What blackbox approve says when no engine answers.
NOT_RUNNING = "Blackbox is not running, so nothing is waiting for your confirmation. Start it with: blackbox dashboard"
#: Said instead of the not-running words while the engine is in its start window (it answers in a moment).
STARTING = "Blackbox is starting: try again in a moment."


def _owner_client(tty: TextIO, not_running: str = NOT_RUNNING) -> Any:
    """The engine SDK's owner client (the key file, the engine proven first: J13), or None with why said on *tty*
    (*not_running*: the words when no engine answers)."""
    from ..kernel import bundled_sdk
    sdk = bundled_sdk.client()
    try:
        bb = bundled_sdk.connect()
    except sdk.errors.EngineTooOld as old:   # a running engine older than this command (restart it after an upgrade)
        print(f"Blackbox's running engine is older than this command: {old.message}. Restart it (blackbox dashboard) "
              "and try again.", file=tty)
        return None
    if not bb.running:
        # WHY the reason connect() recorded, not health(): a second request to an engine that timed out waits again
        print(STARTING if bb.why_not_running == "starting" else not_running, file=tty)
        return None
    if bb.scope != "owner":   # a Client without a key this program may use: its owner calls would be refused
        print("blackbox approve needs Blackbox's owner key: run it as the person Blackbox protects, from your own terminal.", file=tty)
        return None
    return bb


def add_approve_parser(sub: Any) -> None:
    sub.add_parser("approve", help="Confirm held changes from your own terminal (sudo asks for your password)").set_defaults(func=cmd_approve)
