"""The operating-system seam of the agent observer: what it reads to see which agent
processes exist is read here, one module per operating system (per-OS structure, 2026-11-21).

Each function answers raw text, or ``""`` when this machine cannot be read that way, so a missing
tool degrades to "no process seen", never to an error. READ-ONLY by construction: nothing here
(or anywhere in ``observe``) signals, stops or changes a process.

``macos.py`` reads the kernel and ``ps``; ``linux.py`` reads ``/proc`` (and the systemd journal);
``unsupported.py`` sees nothing.

Pattern: **Strategy** (one module per OS) behind a **Facade** (this module).

Usage::

    from . import platform
    platform.process_table()        # "pid ppid <start> command…" lines, "" when unreadable
    platform.process_environment(1234)
    platform.process_users()        # "pid ruid euid" lines (who started each process, who it acts as)
    platform.process_variable(1234, "CLAUDE_CONFIG_DIR")   # one variable's value, spaces kept; "" when unreadable
    platform.process_argv(1234)     # ["claude", "--settings", '{"a": 1}'] — each word whole; [] when unreadable
    platform.process_ancestry(1234, 12)  # [(pid, ppid, started, command)] up its parents; [] gone, None unreadable
    platform.process_path(1234)     # the executable it runs ("" when unreadable)
    platform.package_preload(1234, "LD_PRELOAD", value)   # the preload its own (snap) package set: True / False
    platform.process_sandboxed(1234)   # the kernel runs it in a sandbox: True / False, None when unknown
    platform.host_pid("blackbox-agent-…scope", 2)   # a PID-namespace pid as the host's (Linux below 6.12)
    platform.journal_marks("blackbox-hook", cursor)   # Blackbox's journal marks since the last look; None: no journal
    platform.holds_connection(1234, 51234, 9700)   # pid holds that loopback connection: True / False, None when not told
    platform.agent_scope(1234)      # the agent sandbox scope it runs in: "blackbox-agent-…scope", "" none, None unreadable,
                                    # "not-supported: …" where the OS has none (Linux only)
"""

from __future__ import annotations

import sys

#: The most marks one :func:`journal_marks` call returns: a call that returns this many may have left
#: more (could-not-tell; the caller reports it, LES-PENDING-6de9d4). The Linux reader's
#: ``MAX_JOURNAL_MARKS`` x ``MAX_JOURNAL_PAGES`` (it pages on from the cursor); a test holds them equal.
JOURNAL_WINDOW = 10_000

from .journal_look import cut_short, look_cut_short   # the OS readers below mark a look cut short with it

if sys.platform == "darwin":
    from .macos import (agent_scope, browser_signer, holds_connection, host_pid, journal_marks, package_preload, process_ancestry, process_argv, process_cwd, process_environment, process_path, process_sandboxed,
                        process_table, process_users, process_variable, responsible_pid)
    from ...protect.platform.macos import connection_owner, started as process_started   # the one lookup (the hook runner copies it)
elif sys.platform.startswith("linux"):
    from .linux import (agent_scope, browser_signer, connection_owner, holds_connection, host_pid, journal_marks, package_preload, process_ancestry, process_argv, process_cwd, process_environment, process_path, process_sandboxed,
                        process_started, process_table, process_users, process_variable, responsible_pid)
else:
    from .unsupported import (agent_scope, browser_signer, connection_owner, holds_connection, host_pid, journal_marks, package_preload, process_ancestry, process_argv, process_cwd, process_environment, process_path, process_sandboxed,
                              process_started, process_table, process_users, process_variable, responsible_pid)

__all__ = [
    "JOURNAL_WINDOW",
    "agent_scope",
    "browser_signer",
    "connection_owner",
    "cut_short",
    "holds_connection",
    "host_pid",
    "journal_marks",
    "look_cut_short",
    "package_preload",
    "process_ancestry",
    "process_argv",
    "process_cwd",
    "process_environment",
    "process_path",
    "process_sandboxed",
    "process_started",
    "process_table",
    "process_users",
    "process_variable",
    "responsible_pid",
]
