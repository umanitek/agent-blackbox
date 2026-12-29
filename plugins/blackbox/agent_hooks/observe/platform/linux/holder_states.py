"""What a process holding a connection is in the middle of, read from ``/proc``: exited (:func:`ended`) or forked and
not yet exec'd (:func:`unexeced_fork`). :mod:`.connections` reads a holder in steps while it changes, and a browser
changes all the time: its exited helpers wait to be reaped, its new ones sit between fork and exec (live round
2026-12-24: the paired tab's owner key read as unplaced). Each answer errs on the protective side: anything that can
not be read is neither ended nor an unexec'd fork.

Usage::

    ended("/proc/4242")                       # every thread a zombie or dead: it holds no descriptor
    unexeced_fork(4243, 4242, "/proc")        # 4243 is 4242's fork that has not exec'd since: 4242's own copy
"""

from __future__ import annotations

import os

#: ``/proc/<pid>/task/<tid>/stat`` states of a thread that has exited: zombie, dead.
ENDED_STATES = frozenset("ZX")
#: ``/proc/<pid>/stat`` field indexes (after the name; field 3 is index 0): code start, code end, stack start.
LAYOUT_FIELDS = slice(23, 26)
#: ``/proc/sys/kernel/randomize_va_space`` values under which an exec lays the stack out again (1: stack and
#: mappings, 2: the heap too). 0 or unreadable: an exec of the same binary can not be told from a fork.
RANDOMISED = ("1", "2")


def ended(folder: str) -> bool:
    """Whether the process at *folder* has exited: EVERY thread in its ``task`` folder is a zombie or dead. It holds no
    descriptor (the kernel releases its files before it becomes a zombie), yet its ``fd`` folder refuses (EACCES: no
    memory map left), which read as an unreadable process.

    WHY every thread and not the process's own state: a group leader can exit while its other threads run on and
    hold the file table; that leader shows "Z" too and must stay unreadable. WHY the task folder is listed again
    after the states are read, and must name the same threads: a thread started after the first listing, by a leader
    that then exits, would leave every listed thread a zombie while the new one runs on (review of the placement)."""
    task = os.path.join(folder, "task")
    try:
        threads = os.listdir(task)
        states = []
        for thread in threads:
            with open(os.path.join(task, thread, "stat"), encoding="ascii", errors="replace") as stat:
                states.append(stat.read().rpartition(")")[2].split()[0])
        again = os.listdir(task)
    except (OSError, IndexError):
        return False
    return bool(states) and set(again) == set(threads) and all(state in ENDED_STATES for state in states)


def unexeced_fork(child: int, parent: int, proc_root: str) -> bool:
    """Whether *child* is *parent*'s fork that has NOT exec'd since: the same program file (device and inode), the
    parent's layout (code start, code end, stack start) and the parent's environment block byte for byte, on a
    system that randomises an exec's layout. A fork keeps all of them; an exec, even of the same binary, lays the
    process out again (security review: an exec'd child is any code started with the socket, a second holder).
    Anything that can not be read, and a layout the kernel shows as 0 (a reader that may not trace it), is False."""
    if _read(os.path.join(proc_root, "sys", "kernel", "randomize_va_space")).strip() not in RANDOMISED:
        return False
    mine = _facts(os.path.join(proc_root, str(child)))
    return mine is not None and mine == _facts(os.path.join(proc_root, str(parent)))


def _facts(folder: str) -> tuple[int, int, tuple[str, ...], str] | None:
    """(program device, program inode, layout, environment block) of the process at *folder*; None when unreadable.

    The program and layout are read again AFTER the environment and must be unchanged: an exec landing between the
    reads would otherwise pair a fork's layout with the environment of whatever it exec'd (security review)."""
    before = _program_and_layout(folder)
    environ = _read(os.path.join(folder, "environ"))
    if before is None or not environ or _program_and_layout(folder) != before:
        return None
    return (*before[0], before[1], environ)


def _program_and_layout(folder: str) -> tuple[tuple[int, int], tuple[str, ...]] | None:
    """((program device, inode), layout) of the process at *folder*; None when unreadable or a layout field is 0."""
    try:
        program = os.stat(os.path.join(folder, "exe"))
    except OSError:
        return None
    layout = tuple(_read(os.path.join(folder, "stat")).rpartition(")")[2].split()[LAYOUT_FIELDS])
    if len(layout) != 3 or "0" in layout:
        return None
    return (program.st_dev, program.st_ino), layout


def _read(path: str) -> str:
    """*path*'s text (bytes as latin-1, so an environment block compares byte for byte); "" when it can not be read."""
    try:
        with open(path, encoding="latin-1") as text:
            return text.read()
    except OSError:
        return ""


__all__ = ["ENDED_STATES", "LAYOUT_FIELDS", "RANDOMISED", "ended", "unexeced_fork"]
