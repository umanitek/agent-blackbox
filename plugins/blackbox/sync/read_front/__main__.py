"""``python -m plugins.blackbox.sync.read_front [port]`` — the read front's service entry.

Runs until SIGTERM / SIGINT. The installer registers this beside the node, under the node's user.
"""

from __future__ import annotations

import logging
import signal
import sys
import threading

from ...kernel import code_identity
from ...kernel.config import load_blackbox_config
from .service import serve


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    code_identity.remember()   # the code it starts with: an upgrade restarts it through its service (BB-112)
    stopping = threading.Event()
    code_identity.restart_when_stale(stopping.set, stopping, name="the store read front")
    for name in ("SIGTERM", "SIGINT"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stopping.set())
    serve(load_blackbox_config(), stopping, port=int(argv[0]) if argv else None)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
