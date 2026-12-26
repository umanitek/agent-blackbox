"""``blackbox read-front``: the read front's service entry and the installer's proof step, run through Blackbox's
own command like every other Blackbox service (the dashboard is ``blackbox dashboard``).

WHY a command, not ``python -m`` (BBD-025): the installer started the front with ``<venv>/bin/python -P -m
plugins.blackbox.sync.read_front``. In an engine that ships its own interpreter (a bare ``tools/python`` that its
``hermes`` launcher starts with the code's folders on ``PYTHONPATH`` and the site folder added by a bootstrap), that
python finds no ``plugins`` package, so the front and its proof never ran and verified lookups stayed down. The
``hermes`` program the installer records runs the engine's code in every layout, so every service starts from it.

* ``blackbox read-front serve [port]`` — run the front until SIGTERM (the launchd job and the systemd unit).
* ``blackbox read-front prove <port> --dkg-home <dir> [--wait S] [--node-uid N]`` — wait for the front to answer a
  fresh nonce with this node's proof, then put it in service (:func:`.service.enable`); exit 1, saying why, when it
  never does (the installer then leaves readers asking the store, fail-open).
* ``blackbox read-front recompile [--wait S]`` — after a rollback restarted the front: compile the rules again and
  prove a lookup answers (:mod:`.recompile`); exit 1, saying why, when it does not.

Usage (the installer)::

    "$HERMES_BIN" blackbox read-front serve 7980
    "$HERMES_BIN" blackbox read-front prove 7980 --dkg-home "$BLACKBOX_DKG_HOME" --wait 30
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
import time
from typing import Optional

from ...kernel import constants, store


def add_read_front_parser(sub) -> None:
    """``read-front serve`` and ``read-front prove`` under the ``blackbox`` command (*sub*: its subparsers)."""
    parser = sub.add_parser("read-front", help="The store read front's service and its install proof (run by the installer)")
    steps = parser.add_subparsers(dest="read_front_step", required=True)
    serve = steps.add_parser("serve", help="Run the store read front until stopped")
    serve.add_argument("port", nargs="?", type=int)
    serve.set_defaults(func=_cmd_serve)
    prove = steps.add_parser("prove", help="Put the front in service once it proves it serves this node")
    prove.add_argument("port", type=int)
    prove.add_argument("--dkg-home", required=True)
    prove.add_argument("--wait", type=float, default=30.0)
    prove.add_argument("--node-uid", type=int, default=None)
    prove.set_defaults(func=_cmd_prove)
    again = steps.add_parser("recompile", help="Compile the rules again once the front answers, and prove a lookup does")
    again.add_argument("--wait", type=float, default=60.0)
    again.set_defaults(func=_cmd_recompile)


def _cmd_serve(args: argparse.Namespace) -> int:
    from .__main__ import main
    return main([str(args.port)] if args.port else [])


def _cmd_prove(args: argparse.Namespace) -> int:
    why = prove_and_enable(args.port, args.dkg_home, args.wait, args.node_uid)
    if why:
        print(why, file=sys.stderr)
        return 1
    return 0


def _cmd_recompile(args: argparse.Namespace) -> int:
    from .recompile import compile_again
    why = compile_again(args.wait)
    if why:
        print(why, file=sys.stderr)
        return 1
    return 0


def prove_and_enable(port: int, dkg_home: str, wait: float, node_uid: Optional[int] = None) -> str:
    """Put the front on *port* in service once it answers with *dkg_home*'s node proof within *wait* seconds; "" when it
    is in service, else why not (nothing written). On a root install the record and mark go to the Blackbox home's
    owner."""
    from .service import enable
    deadline = time.monotonic() + wait
    why = store.prove_front(port, dkg_home)
    while why and time.monotonic() < deadline:   # its service starts it in the background: give it its first seconds
        time.sleep(1)
        why = store.prove_front(port, dkg_home)
    if why:
        return why
    enable(port, node_uid)
    if hasattr(os, "geteuid") and os.geteuid() == 0:   # a POSIX root install (no front is registered on Windows)
        _hand_to_the_person()
    return ""


def _hand_to_the_person() -> None:
    """A root install wrote the record and mark root-owned, owner-only: the person's readers must read them, so they go
    to the Blackbox home's owner. Through a descriptor opened without following a link, and never a file with a second
    hard link: the folder is the person's (and an agent's) to write, and a path swapped between a check and a root
    chown would hand them any file (review)."""
    home = constants.blackbox_home()
    owner = os.stat(home)
    for name in (store.READ_FRONT_RECORD, store.FRONT_EXPECTED_MARK):
        # The front IS in service by now: a file changed under the step (an agent deleted the mark, or put a link
        # there) is said on its own, never read as "the front was not proven".
        try:
            descriptor = os.open(home / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            print(f"the read front's {name} could not be handed to the person ({exc.strerror}); re-run the installer",
                  file=sys.stderr)
            continue
        try:
            found = os.fstat(descriptor)
            if stat.S_ISREG(found.st_mode) and found.st_nlink == 1 and found.st_uid == 0:
                os.fchown(descriptor, owner.st_uid, owner.st_gid)
        finally:
            os.close(descriptor)
