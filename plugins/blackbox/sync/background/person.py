"""``blackbox sync`` as the person (or an installer) runs it: through the running engine when there is one (engine SDK
I4, DEC-295), else here — and always here for the engine's own sync child (the worker).

Usage (the CLI's ``sync`` handler)::

    person_sync(args)   # -> the exit code, as ``sync.cmd_sync`` gives it

When an engine answers (the bundled SDK client's owner connection), the command asks ``threats.sync`` and follows the
job: one sync at a time (R2), shown by the dashboard as the job it is. It returns 0 when the job is done; when it
failed, 2 with ``--require-rules`` (as installers read it) else 1.

The WORKER always syncs in this process: the engine's child is told by the ``--worker`` flag the engine passes
(``argv.network_sync_argv``), and — so an engine still running older code during an upgrade, whose child has no flag,
can never wait on itself — by the engine's own process being among this one's ancestors (its pid in ``engine.json``).
``--rebuild-store`` and ``--node-profile-only`` are not syncs: always here.
"""

from __future__ import annotations

import argparse
import threading
import time
from typing import Any, Optional

#: How often the job is asked again, and how long past ``--timeout`` it is followed.
POLL_SECONDS, FOLLOW_MARGIN_SECONDS = 2.0, 120.0


def person_sync(args: argparse.Namespace) -> int:
    from ... import sync   # the package entry's cmd_sync, read at call time: it checks a node exists first
    if not _is_worker(args):
        followed = _through_engine(args)
        if followed is not None:
            return followed
    return sync.cmd_sync(args)


def _is_worker(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "worker", False) or getattr(args, "rebuild_store", False)
                or getattr(args, "node_profile_only", False) or _engine_is_an_ancestor())


def _engine_is_an_ancestor() -> bool:
    import importlib

    import psutil
    from ...kernel import bundled_sdk, constants
    discovery = importlib.import_module(bundled_sdk.client().__name__ + ".discovery")
    try:
        engine_pid = discovery.read_record(constants.blackbox_home()).pid
        return bool(engine_pid) and any(parent.pid == engine_pid for parent in psutil.Process().parents())
    except Exception:   # health: allow BLE001 -- could not tell: sync here, never wait on an engine that may be the caller
        return True


def _through_engine(args: argparse.Namespace) -> Optional[int]:
    """The exit code of a sync the engine ran, or None when no engine answers as the owner's (sync here then)."""
    from ...kernel import bundled_sdk
    sdk = bundled_sdk.client()
    try:
        bb = bundled_sdk.connect()
    except sdk.errors.EngineTooOld:   # an engine older than this command: sync here, as with no engine
        return None
    if not bb.running or bb.scope != "owner":
        return None
    try:
        job = bb.threats.sync()
        print(f"Syncing through the running Blackbox engine (job {job.id})…", flush=True)
        job = _followed(bb, job, deadline=time.monotonic() + int(getattr(args, "timeout", 3600)) + FOLLOW_MARGIN_SECONDS)
    except sdk.errors.BlackboxError as refused:
        print(f"Blackbox sync: the engine refused it ({refused.message}).")
        return 2 if getattr(args, "require_rules", False) else 1
    if job.state == "done":
        print("Blackbox sync: done.")
        return 0
    print(f"Blackbox sync: {'still running in the engine' if job.state == 'running' else 'failed'}"
          f"{f' ({job.error_code})' if job.error_code else ''}; `blackbox status` shows how it goes.")
    return 2 if getattr(args, "require_rules", False) else 1


def _followed(bb: Any, job: Any, *, deadline: float) -> Any:
    pause = threading.Event()
    while job.state == "running" and time.monotonic() < deadline:
        pause.wait(POLL_SECONDS)
        job = bb.jobs.get(job.id)
    return job


__all__ = ["FOLLOW_MARGIN_SECONDS", "POLL_SECONDS", "person_sync"]
