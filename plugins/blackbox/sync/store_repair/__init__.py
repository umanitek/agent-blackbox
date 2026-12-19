"""The node's graph store when it will not open, said plainly, and the one action that rebuilds it.

A store damaged by a full disk (Oxigraph: "Corruption: … WAL recovery stopped at corruption
point") never opens again: the node restarts, its store fails, it restarts, for good, and every
package check against the graph is off. Health read that as "the DKG node is starting" or
"unreachable", and the advice ("Stop and Start") changed nothing.

:func:`damage` reads the end of the node's log: the store is damaged when its last start failed
with a corruption error AFTER the last time it listened. Founder decision (2026-11-30): nothing is
rebuilt by itself (a rebuild downloads the whole graph again, on a disk that just ran out); the
person is told and runs :func:`rebuild` (``blackbox sync --rebuild-store``). The damaged copy is
SET ASIDE, never deleted: it may hold data only this node had (its local audit records), and the
message says how to remove it once it is no longer wanted.

Usage::

    why = damage(cfg.dkg_home)          # "" when the store is not known to be damaged
    print(rebuild(cfg))                 # stops the node, sets the store aside, starts it empty
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

from ...kernel.store import STORE_FOLDER   # re-exported: the store folder is the kernel's (one definition)
#: How much of the end of ``daemon.log`` is read (a failing start writes a few lines a second).
TAIL_BYTES = 512 * 1024
#: A start that failed on a damaged store, and a store that opened.
_DAMAGED = re.compile(r"\[oxigraph\][^\n]*Corruption[^\n]*|\[STORE\] failed to start managed Oxigraph server[^\n]*")
_OPENED = re.compile(r"\[oxigraph\] Listening for requests")
#: How much of the store's own error is shown.
REASON_CHARS = 160


def _tail(path: Path) -> str:
    try:
        with path.open("rb") as log:
            log.seek(max(0, path.stat().st_size - TAIL_BYTES))
            return log.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def damage(dkg_home: str | os.PathLike[str]) -> str:
    """Why the node's store is damaged (its last corruption error, shortened), or "" when it is not
    known to be: no log, no such error, or the store listened since."""
    text = _tail(Path(dkg_home) / "daemon.log")
    failures = list(_DAMAGED.finditer(text))
    if not failures:
        return ""
    opened = [match.start() for match in _OPENED.finditer(text)]
    if opened and opened[-1] > failures[-1].start():
        return ""
    corruption = next((m.group(0) for m in reversed(failures) if "Corruption" in m.group(0)), failures[-1].group(0))
    reason = corruption.split("]", 1)[-1].strip() if corruption.startswith("[") else corruption
    return reason[:REASON_CHARS]


def set_aside(dkg_home: str | os.PathLike[str], now: float | None = None) -> Path | None:
    """Rename the store folder to ``oxigraph-data.damaged-<UTC time>`` (None when there is none).
    A node process that still holds the old folder open goes on writing into the renamed copy;
    the next start creates a fresh, empty store."""
    store = Path(dkg_home) / STORE_FOLDER
    if not store.exists():
        return None
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() if now is None else now))
    aside = store.with_name(f"{STORE_FOLDER}.damaged-{stamp}")
    store.rename(aside)
    return aside


def _size(path: Path) -> int:
    total = 0
    for folder, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += (Path(folder) / name).stat().st_size
            except OSError:
                continue
    return total


def rebuild(cfg) -> str:
    """Stop the node, set its damaged store aside, start it with an empty store; the message to show.

    Refuses (RuntimeError) unless :func:`damage` says the store is damaged: a store that opens is
    never set aside by this command. The graph downloads again through the node's normal sync."""
    from ..managed_node import _daemon_pid, _dkg_sync_environment, _restart_managed_dkg, _stop_managed_dkg
    from .. import node_service
    from ... import ruleset

    why = damage(cfg.dkg_home)
    if not why:
        raise RuntimeError("the graph store is not damaged (its last start did not fail with a corruption "
                           "error); nothing was changed")
    pid = _daemon_pid(cfg)
    if pid is not None and node_service.registered(cfg) is None:
        _stop_managed_dkg(cfg, pid, _dkg_sync_environment(cfg), str(cfg.dkg_bin))
    aside = set_aside(cfg.dkg_home)
    _restart_managed_dkg(cfg)
    # The new copy is a fresh download: fingerprints saved from the old one must not judge it.
    ruleset.live.forget_asset_fingerprints()
    kept = (f"The damaged copy is kept at {aside} ({_size(aside) / 1e9:.1f} GB); delete that folder "
            "when you no longer need it.") if aside else ""
    return ("The graph store was damaged and has been set aside; the node started with an empty store "
            "and downloads the verified threat graph again (this takes hours; `blackbox status` shows "
            f"it). {kept}").strip()


def rebuild_command(cfg) -> int:
    """``blackbox sync --rebuild-store``: :func:`rebuild`, said on the terminal; its exit code."""
    try:
        print(rebuild(cfg))
    except (RuntimeError, OSError) as exc:
        print(f"error: {exc}")
        return 1
    return 0


__all__ = ["STORE_FOLDER", "damage", "rebuild", "rebuild_command", "set_aside"]
