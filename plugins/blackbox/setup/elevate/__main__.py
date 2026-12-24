"""``python -m plugins.blackbox.setup.elevate install|uninstall``: the installer's root step through the system's
password dialog (:mod:`plugins.blackbox.setup.elevate`). Prints what happened; the exit code is the root step's, or
``elevate.REFUSED`` when nothing was asked."""

from __future__ import annotations

import os
import sys

from ... import agent_hooks
from ...kernel import root_ticket
from .. import elevate


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python -m plugins.blackbox.setup.elevate install|uninstall", file=sys.stderr)
        return elevate.REFUSED
    code, said = elevate.run(argv[0], parents=lambda: agent_hooks.process_asker(os.getpid()), env=os.environ,
                             secret=root_ticket.read_secret(os.environ), say=lambda text: print(text, flush=True))
    if said:
        print(said, file=sys.stderr if code else sys.stdout)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
