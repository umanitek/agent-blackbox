"""macOS: who listens on a loopback port, asked of ``lsof``.

macOS has no world-readable socket table, and ``lsof`` run by a user lists only that user's own
processes: a port held by ANOTHER user reads as "could not tell" (None), and the reader then refuses
the front. On a Mac the node runs as the person, so readers can read its token and prove the front
by its challenge answer instead (``kernel.store.endpoints``); this check is the fallback.
"""

from __future__ import annotations

import subprocess
from typing import Optional

LSOF = "/usr/sbin/lsof"
TIMEOUT_SECONDS = 2.0


def listening_uid(port: int) -> Optional[int]:
    """The uid listening on 127.0.0.1:*port* as far as this user can see, None when it cannot be told."""
    try:
        done = subprocess.run([LSOF, "-nP", f"-iTCP@127.0.0.1:{int(port)}", "-sTCP:LISTEN", "-Fu"],
                              capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    owners = {int(line[1:]) for line in done.stdout.splitlines() if line.startswith("u") and line[1:].isdigit()}
    return owners.pop() if len(owners) == 1 else None
