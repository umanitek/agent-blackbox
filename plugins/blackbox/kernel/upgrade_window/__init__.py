"""Whether an upgrade of Blackbox is under way: the one answer every place reads that would let an unjudged call pass.

WHY (2026-12-27, real upgrades on Linux in Block mode): a hook that met the plugin while it was being replaced took the
mix of two versions for a broken Blackbox and let the call go. It happened at more than one step of the install: when the
plugin's folder was swapped, and when git switched the checkout, which rewrites the files of a folder that stays. So the
rule names no step: a tool call that can not be judged while an upgrade is under way is judged again or refused, whatever
the cause; one that can not be judged at any other time still passes (fail open).

Two signs, either is enough: the installer's own lock, and program files changed a moment ago (an update by git or by
Hermes takes no such lock). Both end by themselves, so a broken install never refuses an agent for good. An agent that
makes the signs itself only gets its own calls refused, and only when Blackbox is broken anyway.

Standard library only: copied beside the hook runner (``agent_hooks.RUNNER_FILES``), which asks it with no plugin to load.

Usage::

    under_way(home, plugin_folder)             # refuse what could not be judged now?
    Load(plugin_folder, until).whole()         # raises unless one version was there from the load to the answer
    start_again(argv, home, runner_folder)     # the runner's own files did not fit together
    say_begun()                                # the runner to its launcher: this Python answers the call
"""

from __future__ import annotations

import os
import sys
import time

#: The installer's lock in Blackbox's home (``blackbox-install.sh`` ``INSTALL_LOCK_DIR``: taken before its first change,
#: given back last, after a rollback too; the installer's process id is in ``pid``), and how long one counts unless the
#: process that made it is seen: a killed install leaves its lock behind, and a sandbox may hide the process.
LOCK_NAME, LOCK_COUNTS_SECONDS = ".install.lock", 900.0
#: How much later than its lock an install may seem to have started (``ps`` counts whole seconds), and the longest ``ps`` may take.
START_SLACK_SECONDS, PS_SECONDS = 2.0, 1.0
#: How far a file's time may be ahead of the clock's (they tick apart).
CLOCK_SLACK_SECONDS = 2.0
#: How long after a program file last changed an upgrade may still be going on.
RECENT_SECONDS = 60.0
#: How long the files must have been left alone to be one whole version (git writes a checkout in about a second).
STILL_SECONDS = 2.0
#: How often a runner whose own files do not fit together is started again, and the pause before each start.
STARTS, START_PAUSE_SECONDS = 8, 0.25
_STARTS_VARIABLE = "BLACKBOX_RUNNER_STARTS"
#: What the agent is told of a call refused for this.
BEING_UPDATED = "Blackbox is being updated and could not check this action, so it was refused. Try it again in a moment."


#: Windows: ``st_ctime`` is when the file was made there, not when it last changed.
_CTIME_IS_CREATION = os.name == "nt"


def changed_at(facts: os.stat_result) -> float:
    """When the file with these *facts* (``os.stat``) last changed, epoch seconds: the inode's change time, which a copy that
    keeps an older modification time can not hide. On Windows, which has none, the newer of made and written; a time
    written ahead of the clock does not count there (it would say "just changed" until then)."""
    if not _CTIME_IS_CREATION:
        return facts.st_ctime
    return max(facts.st_ctime, facts.st_mtime if facts.st_mtime <= time.time() + CLOCK_SLACK_SECONDS else 0.0)


def _last_change(folders: tuple) -> float:
    """When a Python file in *folders* last changed; 0.0 when none can be read. Files only: loading the plugin itself makes cache folders."""
    newest = 0.0
    for folder in folders:
        for path, _folders, names in os.walk(folder or os.devnull):
            for name in names:
                if name.endswith(".py"):
                    try:
                        newest = max(newest, changed_at(os.stat(os.path.join(path, name))))
                    except OSError:
                        newest = time.time()   # listed and gone: it is being replaced now
    return newest


def changed_since(moment: float, *folders: str) -> bool:
    """Whether a program file in *folders* changed after *moment* (epoch seconds)."""
    return _last_change(folders) > moment


def under_way(home: str, *folders: str) -> bool:
    """Whether an upgrade is changing Blackbox now: the installer's lock is in *home*, or a file in *folders* just changed."""
    return _locked(os.path.join(home, LOCK_NAME)) or changed_since(time.time() - RECENT_SECONDS, *folders)


def _locked(lock: str) -> bool:
    try:
        made = os.stat(lock).st_mtime
        if time.time() - made < LOCK_COUNTS_SECONDS:
            return True
        with open(os.path.join(lock, "pid"), encoding="utf-8-sig") as handle:
            holder = int(handle.read(32))
        if os.name != "posix" or holder <= 1:
            return False
        os.kill(holder, 0)   # windows-footgun: ok -- POSIX only (above); an install that takes long still holds it
        started = _started(holder)
    except PermissionError:
        return os.path.isdir(lock) and time.time() - os.path.getmtime(lock) < LOCK_COUNTS_SECONDS
    except (OSError, ValueError):
        return False   # none there, not to be seen from here, or its process is gone: the files decide
    return started is not None and started <= made + START_SLACK_SECONDS   # one started later only got the install's number


def _started(pid: int) -> float | None:
    """When the process *pid* started (epoch seconds); None when that can not be read. ``ps -o etime`` is the one way every
    POSIX system has (``[[days-]hours:]minutes:seconds``). It is asked only about a lock past its limit."""
    import subprocess   # late: a hook's start does not pay for it
    try:
        said = subprocess.run(["/bin/ps", "-o", "etime=", "-p", str(pid)], capture_output=True, timeout=PS_SECONDS, check=True, stdin=subprocess.DEVNULL)
        days, _, clock = said.stdout.decode("ascii").strip().rpartition("-")
        seconds = 0
        for part in clock.split(":"):
            seconds = seconds * 60 + int(part)
        return time.time() - int(days or 0) * 86400 - seconds
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def wait_still(until: float, *folders: str) -> None:
    """Return once *folders* were left alone for :data:`STILL_SECONDS`, or at *until* (epoch seconds)."""
    while True:
        left = min(_last_change(folders) + STILL_SECONDS, until) - time.time()
        if left <= 0:
            return
        time.sleep(left)


class Changed(ImportError):
    """The program was replaced while it was in use: whatever it answered proves nothing (:meth:`Load.whole`)."""


class Load:
    """One load of the plugin in *folder*, begun once its files are left alone (at *until* at the latest), and whether it
    was ONE version to the end::

        load = Load(folder, until)
        ...                    # import the plugin and judge
        load.whole()           # raises Changed when the plugin, or any module in use, was changed or replaced meanwhile

    WHY asked after an answer too: a check whose late import met the other version is skipped, not raised. WHY every module
    in use: the libraries the plugin reads with lie outside its folder, and an upgrade replaces those too."""

    def __init__(self, folder: str, until: float, *beside: str) -> None:
        """*beside*: other folders this process runs from (the hook runner's), waited for as well."""
        wait_still(until, folder, *beside)
        self.folder, self.began, self.found = folder, time.time(), _which(folder)

    def whole(self) -> None:
        since = self.began - STILL_SECONDS
        if _which(self.folder) != self.found or changed_since(since, self.folder) or any(_changed(file, since) for file in _files_in_use()):
            raise Changed("the plugin was replaced while it was in use")


def _files_in_use() -> set:
    found = (getattr(module, "__file__", None) for module in list(sys.modules.values()))
    return {file for file in found if isinstance(file, str) and os.path.isabs(file)}


def _changed(file: str, since: float) -> bool:
    try:
        return changed_at(os.stat(file)) > since
    except FileNotFoundError:
        return True
    except OSError:
        return False   # not to be asked from here (a sandbox)


def _which(folder: str) -> tuple | None:
    """Which folder the path names now: another one after an installer renamed the new version into its place."""
    try:
        found = os.stat(folder)
    except OSError:
        return None
    return found.st_dev, found.st_ino


#: Set by the hook launcher (``agent_hooks.launcher``) for the runner it starts.
BEGUN = "BLACKBOX_HOOK_BEGUN"


def say_begun() -> None:
    """Tell the hook launcher that this Python answers the call, before it is read: until then it may try another one.
    It names the open file it listens on in :data:`BEGUN`; nothing is written when something else started this script.
    WHY here: :func:`start_again` answers with nothing but this file to rely on."""
    if os.environ.pop(BEGUN, "") == "3":
        os.write(3, b"1")
        os.close(3)   # the launcher waits for its end: nothing started from here may hold it


def start_again(argv: list, home: str, folder: str) -> None:
    """For the hook runner whose own files, replaced one by one, could not be imported together: start it again (the call
    is not read yet, and the process keeps its age, so its deadline). Still not after :data:`STARTS`: a tool call is
    refused while an upgrade is under way; returns when it is not, or for an event that can not stop anything."""
    starts = os.environ.get(_STARTS_VARIABLE, "")
    done = int(starts) if starts.isascii() and starts.isdigit() else 0
    if done < STARTS and os.name == "posix":
        time.sleep(START_PAUSE_SECONDS)
        os.environ[_STARTS_VARIABLE] = str(done + 1)
        os.execv(sys.executable, [sys.executable, "-I", "-S", *argv])   # windows-footgun: ok -- POSIX only (above)
    if len(argv) < 3 or argv[2] != "pre_tool" or not under_way(home, folder):
        return
    try:
        from answers import deny_output
        out, code = deny_output(argv[1], BEING_UPDATED)
    except Exception:   # health: allow BLE001 -- the answers are what is being replaced: most agents read exit code 2 as "refused"
        out, code = "", 2
    say_begun()   # this is the answer: the next Python would add its own to it, or let the call pass
    sys.stdout.write(out)
    sys.stderr.write(BEING_UPDATED + "\n")
    sys.exit(code)


__all__ = ["BEGUN", "BEING_UPDATED", "LOCK_COUNTS_SECONDS", "LOCK_NAME", "RECENT_SECONDS", "STILL_SECONDS", "Changed", "Load", "changed_since", "say_begun", "start_again", "under_way", "wait_still"]
