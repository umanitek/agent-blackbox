"""Which programs Blackbox never runs as an administrator for an agent — ONE list every layer reads (security review
C4c / K2; LES-137): the sudo go-between (``shields.files.sandbox.brokered.admin``) and each OS's ``run_as_admin``.

A refused program runs whatever it is given next, as another user or in another root (``sudo``, ``su``, ``env``,
``doas``, ``login``, ``pkexec``, ``runuser``, ``setpriv``, ``chroot``), or is a shell builtin a ``sh -c`` line would
read as one (``command``, ``exec``, ``builtin``, ``eval``). It is found as the program itself, and behind any
pass-through program (``nice``, ``nohup``, ``timeout``, ``xargs``, ``find -exec`` …, :data:`PASS_THROUGH`), which runs
the words after it, and as the subcommand that runs another program (``launchctl asuser``): once one is the program, every later word is looked at, options and values included, so no spelling of the
pass-through's own options hides it.

Usage::

    refused_program(["nice", "-n", "5", "sudo", "id"])   # "sudo"
    refused_program(["make", "install"])                  # ""
"""

from __future__ import annotations

import os
import re
from typing import Sequence

NOT_RUN_AS_ADMIN = frozenset({"env", "sudo", "su", "doas", "login", "pkexec", "runuser", "setpriv", "chroot",
                              "command", "exec", "builtin", "eval",
                              # another namespace, user, group, unit or sandbox, or a terminal recorder or multi-call
                              # binary that runs what follows (security re-review M)
                              "nsenter", "unshare", "systemd-run", "sg", "newgrp", "script", "busybox", "sandbox-exec"})
#: Programs that run the words after them as another program.
PASS_THROUGH = frozenset({"nice", "nohup", "timeout", "gtimeout", "xargs", "stdbuf", "setsid", "caffeinate", "arch", "time",
                          "ionice", "chrt", "taskset", "flock", "unbuffer", "watch", "find",
                          # refused themselves too; listed here as well so an OS half that follows a pass-through
                          # program to the real one follows these (``script -q /dev/null su``)
                          "sandbox-exec", "script"})
#: A program that runs another one only through these subcommands (``launchctl asuser 0 …``); its other uses are asked.
RUNS_THROUGH_SUBCOMMAND = {"launchctl": frozenset({"asuser", "bsexec"})}
#: A first word that sets a variable for the program (``DYLD_INSERT_LIBRARIES=… /usr/bin/x``).
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def refused_program(argv: Sequence[str]) -> str:
    """The refused program *argv* would run as an administrator ("NAME=value" for a leading variable setting), or ""."""
    if not argv:
        return ""
    first = os.path.basename(argv[0])
    if ASSIGNMENT.match(argv[0]):
        return argv[0].split("=", 1)[0] + "=value"
    if first in NOT_RUN_AS_ADMIN:
        return first
    if first in RUNS_THROUGH_SUBCOMMAND and len(argv) > 1 and argv[1] in RUNS_THROUGH_SUBCOMMAND[first]:
        return f"{first} {argv[1]}"
    if first in PASS_THROUGH:
        return next((name for word in argv[1:] if (name := os.path.basename(word)) in NOT_RUN_AS_ADMIN), "")
    return ""


__all__ = ["ASSIGNMENT", "NOT_RUN_AS_ADMIN", "PASS_THROUGH", "RUNS_THROUGH_SUBCOMMAND", "refused_program"]
