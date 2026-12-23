"""The sandbox's own tools, first on the SANDBOXED PATH only: a setuid-free ``ps``, a stand-in that
says why for each setuid tool (KI-589; see the package doc), and a ``swift`` that turns off SwiftPM's own
sandbox (BB-078).

Usage::

    refresh_tools(launchers)        # <launchers>/sandbox-tools made current for this macOS
    tools_dir(launchers)            # where they live
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path
from platform import mac_ver

from ......kernel.bounded_files import atomic_write, read_small_text
from ..posix_scripts import standin

TIMEOUT_SECONDS = 5.0
#: The folder beside the launchers whose programs come first on the SANDBOXED PATH only (never the
#: person's own PATH): the setuid-free ``ps`` and the stand-ins for setuid tools.
TOOLS_FOLDER = "sandbox-tools"
#: ``ps`` without its setuid bit runs inside the sandbox with the agent's own rights (KI-589). The
#: copy is signed ad hoc: macOS 27 kills a plain copy of a platform binary (probed 2026-11-22, exit
#: 137), macOS 26 ran one. A copy that still does not run is removed (the stand-in says why).
PS = "/bin/ps"
CODESIGN = "/usr/bin/codesign"
#: Setuid tools that need root to work at all (``top`` reads every process through a root-only
#: library, ``crontab`` the root-owned tables): each existing one gets a stand-in saying why.
#: ``sudo`` is not here: its stand-in is the go-between's (``shims.sudo_shim``, written beside these by ``brokered``).
SETUID_TOOLS = ("/usr/bin/top", "/usr/bin/crontab", "/usr/bin/su", "/usr/bin/at", "/usr/bin/atq",
                "/usr/bin/atrm", "/usr/bin/batch", "/usr/bin/login", "/usr/bin/newgrp", "/usr/bin/quota")
SETUID_NOTE = "macOS doesn't allow setuid programs inside the agent sandbox; run it in your own terminal"
#: The sandbox refuses ScreenCaptureKit (profile.SCREEN_CAPTURE_SERVICES) and running /usr/sbin/screencapture
#: itself; this stand-in, first on the sandboxed PATH, answers at once. It says what THIS tool does, never
#: that screen capture is closed: the older CoreGraphics calls stay open (the review of bf36ec362e).
SCREEN_TOOLS = ("/usr/sbin/screencapture",)
SCREEN_NOTE = "screencapture won't run inside Blackbox's agent sandbox; take the screenshot yourself"
#: SwiftPM compiles and runs Package.swift and plugins inside a sandbox of its own (``sandbox-exec``), which macOS
#: refuses to start inside another (``sandbox_apply: Operation not permitted``: every ``swift package resolve`` /
#: ``swift build`` failed, BB-078, the live round M7). The agent's run is already inside Blackbox's sandbox,
#: which keeps applying to the manifest and plugins, so the stand-in adds SwiftPM's own ``--disable-sandbox`` to
#: the commands that build (measured 2026-12-14: resolve and build complete; a second flag is harmless).
#: ``swift`` alone, a script or the REPL run unchanged; calling ``swift-build`` directly is not covered.
SWIFT = "/usr/bin/swift"
SWIFTPM_COMMANDS = ("build", "test", "run", "package")
_TOOLS_STAMP = ".macos"
#: The tools' layout, in the stamp: a folder made by an earlier layout is rebuilt.
_LAYOUT = "ps-wrapped-2 swift-1 sudo-brokered-1"
#: Where the setuid-free copy of ``ps`` itself lives; ``ps`` is the wrapper below.
PS_REAL = ".ps-real"
#: What ``ps`` says when asked for other programs' environments. It says what THIS ps does, never that
#: the environments are closed (``-E``, or ``e`` in an old-style
#: first word such as ``ps eww``). WHY: environments hold API keys and tokens, and Seatbelt can not
#: refuse the kernel call ``ps`` makes (KERN_PROCARGS2 is never asked of the sandbox; DEC-172). The
#: wrapper takes away the easy, everyday route: an agent pasting every program's tokens into its
#: transcript.
PS_ENV_NOTE = "ps won't show other programs' environments here (they hold keys and tokens)"


def tools_dir(launchers: str) -> str:
    return os.path.join(launchers, TOOLS_FOLDER)


def _stamp() -> str:
    """What the tool copies were made from: this macOS and the ``ps`` it ships."""
    try:
        found = os.stat(PS)
    except OSError:
        return ""
    return f"{mac_ver()[0]} {os.uname().version} {found.st_size} {found.st_mtime_ns} {_LAYOUT} screen-1\n"


def refresh_tools(launchers: str, wanted: bool = True) -> bool:
    """Makes ``<launchers>/sandbox-tools`` hold a setuid-free copy of ``ps`` and a stand-in for each
    setuid tool here (:data:`SETUID_TOOLS`), again whenever macOS (or its ``ps``) changed; removes
    the folder when no agent is sandboxed (*wanted* False). Answers True when it wrote them.
    Fail-open: a Mac without ``/bin/ps`` or a read-only folder keeps none."""
    folder, stamp = tools_dir(launchers), _stamp()
    if not wanted:
        shutil.rmtree(folder, ignore_errors=True)
        return False
    marker = os.path.join(folder, _TOOLS_STAMP)
    if stamp and read_small_text(marker, len(stamp) + 1) == stamp and os.access(os.path.join(folder, "ps"), os.X_OK):
        return False
    try:
        os.makedirs(folder, exist_ok=True)
        if stamp:
            _copy_ps(os.path.join(folder, PS_REAL))
            atomic_write(Path(os.path.join(folder, "ps")), ps_wrapper(), mode=0o755)
        for tool in SETUID_TOOLS:
            standin = os.path.join(folder, os.path.basename(tool))
            if os.path.exists(tool) and os.stat(tool).st_mode & (stat.S_ISUID | stat.S_ISGID):
                atomic_write(Path(standin), _standin(os.path.basename(tool)), mode=0o755)
        if os.path.exists(SWIFT):
            atomic_write(Path(os.path.join(folder, "swift")), swift_wrapper(), mode=0o755)
        for tool in SCREEN_TOOLS:
            if os.path.exists(tool):
                atomic_write(Path(os.path.join(folder, os.path.basename(tool))), _standin(os.path.basename(tool), SCREEN_NOTE), mode=0o755)
        atomic_write(Path(marker), stamp, mode=0o644)
    except OSError:
        return False
    return True


def _copy_ps(target: str) -> None:
    """A copy of ``ps`` at *target* without the setuid bit (copyfile copies bytes only), signed ad
    hoc, kept only when it runs."""
    shutil.copyfile(PS, target)
    os.chmod(target, 0o755)
    try:
        subprocess.run([CODESIGN, "--force", "--sign", "-", target], capture_output=True, timeout=TIMEOUT_SECONDS, check=False)
        runs = subprocess.run([target, "-p", str(os.getpid()), "-o", "pid="], capture_output=True,
                              timeout=TIMEOUT_SECONDS, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        runs = False
    if not runs:
        atomic_write(Path(target), _standin("ps"), mode=0o755)


def swift_wrapper() -> str:
    """The sandbox's ``swift``: SwiftPM's commands with ``--disable-sandbox`` (:data:`SWIFTPM_COMMANDS`), the rest as is."""
    return f"""#!/bin/sh
case "$1" in {"|".join(SWIFTPM_COMMANDS)}) command=$1; shift; exec {SWIFT} "$command" --disable-sandbox "$@";; esac
exec {SWIFT} "$@"
"""


def ps_wrapper() -> str:
    """The sandbox's ``ps``: refuses showing environments (:data:`PS_ENV_NOTE`), runs the setuid-free
    copy beside it (:data:`PS_REAL`) for everything else, with ``COMMAND_MODE`` removed: in the legacy
    mode (``COMMAND_MODE=legacy``) a plain ``-e`` shows environments too (``man ps``, LEGACY)."""
    return f"""#!/bin/sh
case "$1" in -*) ;; *e*) echo "ps: {PS_ENV_NOTE}" >&2; exit 1;; esac
for word in "$@"; do
  case "$word" in --*) ;; -*E*) echo "ps: {PS_ENV_NOTE}" >&2; exit 1;; esac
done
exec /usr/bin/env -u COMMAND_MODE "$(/usr/bin/dirname "$0")/{PS_REAL}" "$@"
"""


def _standin(name: str, note: str = SETUID_NOTE) -> str:
    return standin(name, note)


__all__ = ["CODESIGN", "PS", "PS_ENV_NOTE", "PS_REAL", "SCREEN_NOTE", "SCREEN_TOOLS", "SETUID_NOTE", "SETUID_TOOLS", "SWIFT", "SWIFTPM_COMMANDS", "TIMEOUT_SECONDS", "TOOLS_FOLDER", "ps_wrapper", "refresh_tools", "swift_wrapper", "tools_dir"]
