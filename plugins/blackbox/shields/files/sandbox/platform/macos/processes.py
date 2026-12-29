"""What a process is, and stopping one, for the ``stop-processes`` broker (outside the sandbox).

Usage::

    describe(8240)      # ProcessFacts(uid=501, path="/opt/homebrew/bin/node", args="node server.js", started="Thu Nov 26 …")
    terminate(8240, still_the_one)     # True when the signal was sent
"""

from __future__ import annotations

import os
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from platform import machine
from typing import Callable, Collection, Mapping, Optional

from ......kernel import constants
from ..sandbox_check import SandboxCheck, same_process
from .launchers import LAUNCH_CONTROL, LAUNCH_PROBE_PREFIX, STARTED_FOLDER

PS = "/bin/ps"
TIMEOUT_SECONDS = 5
#: How a sentence names this operating system ("it is part of macOS").
SYSTEM_NAME = "macOS"
#: Where macOS's own programs live: never stopped for an agent.
SYSTEM_PREFIXES = ("/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/Library/Apple/", "/Library/Application Support/Apple/")


@dataclass(frozen=True)
class ProcessFacts:
    """One process: its owner's ``uid``, its program ``path``, its command line ``args`` and when
    it ``started`` (``ps -o lstart``, "" when unknown) — with *path*, what tells a process from a
    later one that got the same number."""

    uid: int
    path: str
    args: str
    started: str = ""


def _ps(words: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([PS, *words], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TIMEOUT_SECONDS, check=False)


def describe(pid: int) -> Optional[ProcessFacts]:
    """The facts of *pid*, or None when it is not running (or can not be read)."""
    try:
        done = _ps(["-o", "uid=", "-o", "comm=", "-p", str(pid)])
        args = _ps(["-o", "args=", "-p", str(pid)]).stdout.strip()
        started = _ps(["-o", "lstart=", "-p", str(pid)]).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    head = done.stdout.strip().split(None, 1)
    if done.returncode != 0 or len(head) != 2 or not head[0].isdigit():
        return None
    return ProcessFacts(int(head[0]), head[1], args, started)


def is_system(path: str) -> bool:
    return path.startswith(SYSTEM_PREFIXES)


def terminate(pid: int, confirm: Callable[[], bool]) -> bool:
    """Asks *pid* to stop (SIGTERM) when *confirm* says yes; True when the signal was sent.
    macOS has no handle that pins a process, so the check runs immediately before the signal."""
    if not confirm():
        return False
    try:
        os.kill(pid, signal.SIGTERM)   # windows-footgun: ok (macOS module)
    except OSError:
        return False
    return True


#: ``sandbox_check``'s filter type for a Mach service's global name, and the flag that keeps the question out of the
#: system log. WHY the flag: the helper reads refusals from that log, so a question would show as the agent's own try.
_GLOBAL_NAME = 2
_NO_REPORT = 0x40000000


def started_folder() -> Path:
    """Where the launcher records each start by its nonce (``sandbox.layout.started_dir``, which imports this package,
    so the path is named here too; a drift test holds them together)."""
    return constants.blackbox_home() / "sandbox" / STARTED_FOLDER


def _sandbox_check(pid: int, operation: bytes, name: bytes, flags: int = 0) -> int:
    """``sandbox_check(pid, operation, SANDBOX_FILTER_GLOBAL_NAME | flags, name)``: 1 when *pid*'s profile refuses *operation* on
    *name*, 0 when it allows it, anything else an error (never an answer: the re-review, J7). WHY two call shapes: *name*
    is a variadic argument; Apple's arm64 passes those on the stack, which ctypes reaches only as a ninth fixed argument
    after eight register words (LES-299; measured on macOS 27.2.1); x86_64 passes it like any fourth argument. The form
    with no operation is never used: it answers 1 for any Seatbelt profile, and for a pid nobody holds."""
    import ctypes   # WHY here: only the session-start check asks
    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    word, text = ctypes.c_int, ctypes.c_char_p
    if machine() == "arm64":
        call = ctypes.CFUNCTYPE(word, word, text, word, word, word, word, word, word, text)(("sandbox_check", library))
        return call(pid, operation, _GLOBAL_NAME | flags, 0, 0, 0, 0, 0, name)
    call = ctypes.CFUNCTYPE(word, word, text, word, text)(("sandbox_check", library))
    return call(pid, operation, _GLOBAL_NAME | flags, name)



def refuses_service(pid: int, name: str) -> Optional[bool]:
    """Whether *pid*'s sandbox refuses it the Mach service *name*; None when macOS gave no clear answer. Never logged."""
    try:
        answer = _sandbox_check(pid, b"mach-lookup", name.encode(), _NO_REPORT)
    except (OSError, AttributeError):
        return None
    return bool(answer) if answer in (0, 1) else None


#: How long after the launcher read its profile its record may be written, in seconds: a rewrite may fall in between.
RECORD_SECONDS = 5.0


@dataclass(frozen=True)
class Launch:
    """One recorded launch: its *nonce*, the *pid* it started as (0 when unread), the *digest* of its profile and *when*
    it was recorded."""

    nonce: str
    pid: int
    digest: str
    when: float = 0.0


def launches() -> Optional[list[Launch]]:
    """Every recorded launch; None when they can not be read."""
    try:
        entries = [entry for entry in started_folder().iterdir() if entry.is_file()]
        words = [(entry, entry.read_text(encoding="utf-8-sig").split() + ["", ""]) for entry in entries]
        records = [Launch(entry.name, int(each[0]) if each[0].isdigit() else 0, each[1], entry.stat().st_mtime) for entry, each in words]
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError):
        return None
    return records


def _judge(pid: int, digests: Mapping[str, float]) -> SandboxCheck:
    """SANDBOXED only when the profile allows the control name (exactly 0) and refuses the probe name (exactly 1) of a
    recorded launch whose profile digest is one of *digests* and which began before that profile was replaced; any other
    answer from ``sandbox_check`` is none."""
    control = _sandbox_check(pid, b"mach-lookup", LAUNCH_CONTROL.encode())
    if control == 1:
        return SandboxCheck.NOT_SANDBOXED   # a deny-by-default profile: it refuses every name, ours included
    if control != 0:
        return SandboxCheck.COULD_NOT_TELL
    recorded = launches()
    if recorded is None:
        return SandboxCheck.COULD_NOT_TELL
    for launch in recorded:
        answer = _sandbox_check(pid, b"mach-lookup", (LAUNCH_PROBE_PREFIX + launch.nonce).encode())
        if answer not in (0, 1):
            return SandboxCheck.COULD_NOT_TELL
        if answer == 1:
            until = digests.get(launch.digest)
            return SandboxCheck.SANDBOXED if until is not None and launch.when <= until + RECORD_SECONDS else SandboxCheck.NOT_SANDBOXED
    return SandboxCheck.NOT_SANDBOXED


def process_is_sandboxed(pid: int, reference_pid: Optional[int] = None, *, digests: Collection[str] = (),
                         started: Optional[float] = None) -> SandboxCheck:
    """Whether *pid* runs under a profile Blackbox's launcher started, asked of macOS (``sandbox_check``), in the
    signature every OS shares.
    *digests*: the profile digests Blackbox rendered for this agent (none: COULD_NOT_TELL); the launch record names
    the digest of the profile it ran, and only a launch of one of them counts. With a mapping (``profiles.known_digests``)
    each counts for the launches before the time it gives, when Blackbox replaced that profile. *started*: the start time the caller
    saw for *pid* (``sandbox_check.process_started``), which pins it before and after the question through
    ``sandbox_check.same_process`` (the re-review, J7; L1); none is COULD_NOT_TELL.
    *reference_pid* is the Linux half's (a process to compare namespaces with); macOS ignores it.
    SANDBOXED only when the profile refuses that launch's probe name and allows the control name
    (``launchers.LAUNCH_PROBE_PREFIX`` / ``LAUNCH_CONTROL``) — never "some Seatbelt profile": Codex and Claude Code
    bring their own. NOT_SANDBOXED for any other process; COULD_NOT_TELL for a pid of 0 or below, no start time or one that is
    not the one the caller saw, a process gone, launches that can not be read, or an answer that is not exactly 0
    or 1."""
    # The pid is pinned before and after the question by the ONE shared definition (L1): sandbox_check.same_process.
    if type(pid) is not int or pid <= 0 or not digests or not same_process(pid, started):
        return SandboxCheck.COULD_NOT_TELL
    try:
        answer = _judge(pid, digests if isinstance(digests, Mapping) else dict.fromkeys(digests, float("inf")))
    except (OSError, AttributeError):
        return SandboxCheck.COULD_NOT_TELL
    return answer if same_process(pid, started) else SandboxCheck.COULD_NOT_TELL

__all__ = ["SYSTEM_NAME", "SYSTEM_PREFIXES", "Launch", "ProcessFacts", "describe", "is_system", "launches", "process_is_sandboxed", "refuses_service",
           "started_folder", "terminate"]
