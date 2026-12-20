"""``python -m plugins.blackbox.sync.read_front [port]`` — the read front's service entry.

Runs until SIGTERM / SIGINT. The installer registers this beside the node, under the node's user.
"""

from __future__ import annotations

import logging
import signal
import sys
import threading

from ...kernel.config import load_blackbox_config
from .service import serve


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stopping = threading.Event()
    for name in ("SIGTERM", "SIGINT"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stopping.set())
    serve(load_blackbox_config(), stopping, port=int(argv[0]) if argv else None)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
