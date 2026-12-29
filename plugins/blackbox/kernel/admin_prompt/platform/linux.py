"""Linux's half of :mod:`kernel.admin_prompt`. One command a sandboxed agent asked to run as an administrator, run on Linux through the system's own ``pkexec``
(polkit's password dialog), once — the platform half of the ``admin`` broker (``brokered/admin.py``; DEC-257).

The broker has parsed the command and asked the person (Blackbox's own ask, naming the agent; the system's password is
the second factor). This module decides only what runs, and runs exactly that (security review of the 1.9.1 everyday
sandbox, 2026-12-21, C1/C2/C4/C5):

* **The system's pkexec only** (:func:`system_pkexec`): the first of :data:`PKEXEC_PLACES` that is set-user-id and
  held by root with every folder above it (``kernel.root_owned.held_by_root``). Never one found by name on a PATH.
* **The program is the system's, resolved once** (:func:`program_of`): a bare name is looked up on :data:`SYSTEM_PATH`
  only, never the agent's PATH; a full path is taken as given. Either is resolved (links followed) ONCE, must sit
  directly in a system folder and be held by root, and that resolved path is what pkexec runs — a link the agent
  re-points while the dialog waits changes nothing (C1). A relative path is refused.
* **What the person approves is what runs** (:func:`refusal`, C4): no program that runs another or changes the user
  (``kernel/admin_programs``, the one list every layer reads: K2), no first word ``NAME=value``, and no argument — nor an option's value (``--file=./x``,
  ``-f./x``) — naming a file or folder the agent can change (not held by root), or a path not made yet whose nearest
  existing folder the agent can write (it could plant a file or a link there): the person approves a name, and the
  agent could change what it holds before or during the run. A relative value is judged where it lands: in ``/``.
* **What the dialog shows is the command** (C2): polkit shortens a long line, so an argument holding a run of spaces or
  a tab, a control or a hidden character is refused.
* **Where it runs** (C5): always in ``/`` (polkit versions differ), and a relative word that names something in the
  asker's *folder* is refused, since in ``/`` it would name another file; *folder* must be one absolute existing folder
  in its own spelling.
* **Timed in two parts** (C6): the dialog's wait (:data:`DIALOG_SECONDS`, while the child is still pkexec, read from
  ``/proc/<pid>/comm``) and the command's run (:data:`RUN_SECONDS`). A dialog nobody answers is closed, and the answer
  says the command may not have run, or may have started just before (CR2: one approved just before the close may run);
  a command past its time is said to be still running as administrator and is never stopped (it is root's by then) —
  the agent is never told a command that ran did not (LES-142).
* **Once**: polkit's ``org.freedesktop.policykit.exec`` asks every time (``auth_admin``); nothing is kept between runs;
  a cleared environment and no input.

Stated: pkexec shows polkit's own text with the command line, not the broker's prompt, and writes the command line to
the system's authentication log (:data:`ADMIN_LOG_NOTE`, for the broker's ask). A session with no polkit agent (a
server reached over ssh) can not show a dialog: pkexec answers 127 and the person is told to run it themselves.
Residual: a program that reads a folder's files by itself (``make``, ``pip install .`` in a root-held folder) reads
what is there when it runs.

Usage::

    code, output = run_as_admin(["apt", "install", "ripgrep"], "Blackbox: Claude Code wants to run this …", "/home/me/p")
"""

from __future__ import annotations

import contextvars
import functools
import os
import re
import stat
import subprocess
import threading
import time
from collections import deque

from ...admin_programs import refused_program
from ...display_safety import show_hidden
from ...root_owned import held_by_root

#: Where the system's sudo is installed (most distributions /usr/bin; older /bin; NixOS's setuid wrapper; /usr/sbin).
SUDO_PLACES = ("/usr/bin/sudo", "/bin/sudo", "/run/wrappers/bin/sudo", "/usr/sbin/sudo")
#: Where the system's pkexec is installed (Debian/Ubuntu, Fedora, Arch: /usr/bin; older: /bin).
PKEXEC_PLACES = ("/usr/bin/pkexec", "/bin/pkexec")
#: The no-op the system protection helper's install places beside it (its ``install::CONFIRM_NAME``), which Blackbox's
#: own polkit action ``org.blackbox.confirm`` names, so the person's confirmation dialog says Blackbox's message.
CONFIRM_PROGRAM = "/usr/local/libexec/blackbox/blackbox-confirm"
#: What the dialog runs where the helper has not placed it (polkit then says its own "run /bin/true").
PLAIN_CONFIRM = "/bin/true"
#: The system's env, which starts the command in / when pkexec can not keep the folder (polkit before 121).
SYSTEM_ENV = "/usr/bin/env"
#: The first polkit whose pkexec keeps the working folder when asked (``--keep-cwd``); an older one moves to the target
#: user's home (measured: ``sudo pwd`` printed /root on polkit 124 without it).
KEEP_CWD_SINCE = 121
#: The only folders a program is looked up in and may sit in: the system's, never the agent's PATH.
SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
#: Spacing polkit's dialog would shorten or a reader would miss (C2).
PADDING = re.compile(r"[ \t]{2,}|\t")
#: What the person is told before the password dialog (for the broker's ask): pkexec logs the command line.
ADMIN_LOG_NOTE = "the command and its arguments are written to the system's log"
#: How long the password dialog may wait for the person.
DIALOG_SECONDS = 300
#: How long the command may run once the person answered, before the agent is told it is still running.
RUN_SECONDS = 900
#: How often the dialog's wait checks whether the child is still pkexec.
POLL_SECONDS = 0.25
#: The name a child has while it is still pkexec asking (``/proc/<pid>/comm``); after the password it is the program's.
ASKING = "pkexec"
#: The most output kept (the tail: a command's error is at its end).
MAX_OUTPUT = 64 * 1024
#: The codes this module answers with when it ran nothing (pkexec's own: 126 refused, 127 could not ask).
REFUSED = 126
#: pkexec's code when it could not ask (no authentication agent) — and, on polkit 124, when the person ended the dialog.
NO_DIALOG = 127
TIMED_OUT = 124
YOURSELF = "run it yourself"
CHANGEABLE = "runs a file the agent can change, so it is not run as an administrator for an agent"


def system_pkexec() -> str:
    """The system's own pkexec (see the module doc), or "" when this machine has none."""
    for place in PKEXEC_PLACES:
        try:
            facts = os.stat(place)
        except OSError:
            continue
        if stat.S_ISREG(facts.st_mode) and facts.st_mode & stat.S_ISUID and held_by_root(place):
            return place
    return ""


def confirm_program() -> str:
    """What the person's confirmation dialog runs through pkexec: :data:`CONFIRM_PROGRAM` when it is a regular file held
    by root with every folder above it (pkexec runs it as root, so a copy anyone else could change is never run), else
    :data:`PLAIN_CONFIRM`. Both do nothing and answer 0; only the dialog's message differs."""
    try:
        facts = os.lstat(CONFIRM_PROGRAM)
    except OSError:
        return PLAIN_CONFIRM
    return CONFIRM_PROGRAM if stat.S_ISREG(facts.st_mode) and held_by_root(CONFIRM_PROGRAM) else PLAIN_CONFIRM


def _system_folders() -> set[str]:
    return {os.path.realpath(folder) for folder in SYSTEM_PATH.split(os.pathsep) if folder}


def _version_text(pkexec: str) -> str:
    try:
        return subprocess.run([pkexec, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False,
                              env={"PATH": SYSTEM_PATH, "LANG": "C"}).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


@functools.lru_cache(maxsize=4)
def pkexec_version(pkexec: str) -> int:
    """*pkexec*'s polkit major version (``pkexec version 124`` -> 124; ``0.105`` -> 0; unreadable -> 0, the old path)."""
    found = re.search(r"pkexec version (\d+)", _version_text(pkexec))
    return int(found.group(1)) if found else 0


def _in_root_folder(pkexec: str) -> list[str]:
    """What goes between pkexec and the program so the command runs in / (the folder the dialog names): ``--keep-cwd``
    on polkit 121+, else the system's env changing to / first (shown in the dialog)."""
    return ["--keep-cwd"] if pkexec_version(pkexec) >= KEEP_CWD_SINCE else [SYSTEM_ENV, "--chdir=/"]


def program_of(name: str) -> str:
    """The resolved absolute path of the system program *name* names (see the module doc), or "" when it is not one."""
    if os.sep in name:
        candidates = [name] if os.path.isabs(name) else []
    else:
        candidates = [os.path.join(folder, name) for folder in SYSTEM_PATH.split(os.pathsep) if folder]
    folders = _system_folders()
    for path in candidates:
        real = os.path.realpath(path)
        if os.path.dirname(real) in folders and os.path.isfile(real) and os.access(real, os.X_OK) and held_by_root(real):
            return real
    return ""


def _folder_refusal(folder: str) -> str:
    if not os.path.isabs(folder) or show_hidden(folder, limit=len(folder)) != folder:
        return "the working folder must be an absolute folder, shown as itself"
    if os.path.realpath(folder) != folder or not os.path.isdir(folder):
        return f"the working folder must be one existing folder in its own spelling ({os.path.realpath(folder)})"
    return ""


def _values(word: str) -> list[str]:
    """The parts of *word* that may name a file: the word, what follows an ``=``, a short option's attached value."""
    values = [word]
    if "=" in word:
        values.append(word.split("=", 1)[1])
    if word.startswith("-") and not word.startswith("--") and len(word) > 2:
        values.append(word[2:])
    return [value for value in values if value]


def refusal(argv: list[str], folder: str) -> str:
    """Why *argv* is not run as an administrator for an agent asking from *folder* (see the module doc), or ""."""
    if not argv or not all(isinstance(word, str) and word for word in argv):
        return "one command, as words"
    if any(show_hidden(word, limit=len(word)) != word or "\x00" in word or PADDING.search(word) for word in argv):
        return "the command holds characters or spacing the password dialog would not show as they are"
    refused = refused_program(argv)   # the ONE list (kernel/admin_programs, K2): also behind nice, timeout, xargs…
    if refused.endswith("=value"):
        return "a first word NAME=value is an assignment, not a program; it is not run as an administrator"
    if refused:
        return f"{refused} is not run as an administrator for an agent"
    reason = _folder_refusal(folder)
    if reason:
        return reason
    for word in argv[1:]:
        for value in _values(word):
            if value in (".", "..") or value.startswith(("./", "../")) or (
                    not os.path.isabs(value) and os.path.lexists(os.path.join(folder, value))):
                return f"{value} is relative to the agent's folder, and the command runs in /: give its full path"
            place = os.path.join("/", value)   # where the command, run in /, finds it
            if not _held(place):
                return f"{CHANGEABLE}: {place}"
    return ""


def _held(place: str) -> bool:
    """True when *place* is root's, or does not exist yet and the nearest folder above it that does is root's: the
    agent can not make a file or a link there before or during the run (``tee``, ``cp``, ``-o`` would then write as
    root through it). A plain word (``install``, ``-y``) is a place in / that does not exist: it passes."""
    while not os.path.lexists(place):
        parent = os.path.dirname(place)
        if parent == place:
            return True
        place = parent
    return held_by_root(place)


def _start(argv: list[str], **options: object) -> subprocess.Popen:
    return subprocess.Popen(argv, **options)   # type: ignore[call-overload]


def _comm(pid: int) -> str:
    """The child's process name, or "" once it can not be read (hidepid, or it ended): read as "no longer asking"."""
    try:
        with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace") as handle:
            return handle.read(64).strip()
    except OSError:
        return ""


def _collect(stream, kept: deque) -> None:
    for chunk in iter(lambda: stream.read(4096), ""):
        kept.append(chunk)


def _close_dialog(child) -> str:
    """Stop a pkexec still asking; what the agent is told (C6)."""
    try:
        child.kill()
        child.wait(timeout=POLL_SECONDS * 20)
    except (OSError, subprocess.TimeoutExpired):
        return (f"The password dialog waited {DIALOG_SECONDS} seconds and could not be closed: the person may still answer it, "
                "so check whether the command ran before asking again.")
    # WHY never "nothing was run" (CR2, review): the person may have approved just before the close, and a root command
    # that pkexec had already started keeps running after the dialog's process is stopped.
    return (f"The password dialog waited {DIALOG_SECONDS} seconds and nobody answered: it was closed. The command may not have "
            "run, or may have started just before: check its effect before asking again.")


def _outcome(child) -> tuple[int | None, str]:
    """Wait out the dialog, then the run: ``(exit code, "")`` once it ended, ``(None, what to say)`` on a timeout."""
    deadline = time.monotonic() + DIALOG_SECONDS
    while child.poll() is None and _comm(child.pid) == ASKING:
        if time.monotonic() >= deadline:
            return None, _close_dialog(child)
        try:
            child.wait(timeout=POLL_SECONDS)
        except subprocess.TimeoutExpired:
            continue
    try:
        return child.wait(timeout=RUN_SECONDS), ""
    except subprocess.TimeoutExpired:
        return None, (f"The command started and is still running as administrator after {RUN_SECONDS} seconds; Blackbox can not "
                      "stop it (it is root's). Check its effect before running it again.")


#: What polkit says when the person said no: dismissed the dialog, or failed to give the password.
CANCELLED_WORDS = ("Not authorized", "Request dismissed")
#: The line pkexec writes before polkit's reason.
PKEXEC_REFUSAL = "Error executing command as another user:"


def admin_dialog_cancelled(code: int, output: str) -> bool:
    """True when *code* and *output* (what :func:`run_as_admin` answered) mean the PERSON said no in the password
    dialog: pkexec's 126 with polkit's own refusal. Blackbox's own refusals (126 with its own words), a session with no
    dialog (127), a dialog nobody answered (124) or a command that ran are not (the broker's one-hour cool-down after a
    cancelled dialog reads this; security review C3)."""
    # WHY 127 too: measured on polkit 124, a dialog the person ended (Ctrl-C, Ctrl-D) exits 127 with "Not authorized";
    # 127 without polkit's refusal words (no authentication agent) is not the person's no.
    return code in (REFUSED, NO_DIALOG) and PKEXEC_REFUSAL in output and any(word in output for word in CANCELLED_WORDS)


def admin_refusal(argv: list[str], prompt: str, folder: str = "/") -> str:
    """Why *argv* would be refused by :func:`run_as_admin` for an agent asking from *folder* ("" when it would run):
    the broker asks this BEFORE Blackbox's question (security review K4), so the person is never asked about a command
    that can not run. *prompt* is the broker's (pkexec shows polkit's own text)."""
    del prompt
    reason = refusal(argv, folder)
    if reason or program_of(argv[0]):
        return reason
    return _not_the_systems(argv[0])


def _not_the_systems(name: str) -> str:
    return (f"{name} is not a program the system installed (root's, directly in {SYSTEM_PATH}): Blackbox does not run it "
            "as an administrator for an agent")


def run_as_admin(argv: list[str], prompt: str, folder: str = "/") -> tuple[int, str]:
    """Run *argv* as an administrator through the system's pkexec, once, for an agent asking from *folder*:
    ``(exit code, output)``. *prompt* is the broker's; pkexec shows polkit's own text with the command line."""
    del prompt   # polkit shows its own message with the command line; the broker's ask names who asks
    reason = refusal(argv, folder)
    if reason:
        return REFUSED, f"Blackbox does not run this as an administrator: {reason}; {YOURSELF}."
    pkexec = system_pkexec()
    if not pkexec:
        return REFUSED, f"This machine has no system pkexec (root's, set-user-id, at {', '.join(PKEXEC_PLACES)}): nothing was run; {YOURSELF}."
    program = program_of(argv[0])
    if not program:
        return REFUSED, f"{_not_the_systems(argv[0])}; {YOURSELF}."
    return _through_pkexec(pkexec, program, argv[1:])


def _through_pkexec(pkexec: str, program: str, args: list[str]) -> tuple[int, str]:
    """Run the resolved *program* with *args* through *pkexec*, in ``/`` with a cleared environment and no input, the
    dialog and the run timed apart (C6): ``(exit code, output)``. Every check is the caller's, done before this."""
    try:
        child = _start([pkexec, *_in_root_folder(pkexec), program, *args], env={"PATH": SYSTEM_PATH, "LANG": "C.UTF-8"}, cwd="/", stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    except OSError as error:
        return REFUSED, f"pkexec could not be started ({error.strerror}); nothing was run; {YOURSELF}."
    kept: deque = deque(maxlen=MAX_OUTPUT // 4096 + 1)
    # WHY a copied context: ContextVars (the profile Hermes serves, its secret scope) do not cross a bare Thread. This
    # is spawn_context_thread's mechanism without importing Hermes' agent package, which the kernel can not count on
    # (the hooks also run under other agents).
    reader = threading.Thread(target=contextvars.copy_context().run, args=(_collect, child.stdout, kept),
                              name="blackbox-admin-output", daemon=True)
    reader.start()
    code, said = _outcome(child)
    reader.join(timeout=1 if code is None else 5)
    output = "".join(kept)[-MAX_OUTPUT:]
    if code is None:
        return TIMED_OUT, f"{output}\n{said}" if output else said
    if code == 127 and "authentication agent" in output.lower():
        output += (f"\nThis session has no password dialog (no polkit agent, as on a server reached over ssh), so nobody "
                   f"could be asked; {YOURSELF}.")
    return code, output



#: The one program :func:`run_fixed` runs: Blackbox's own fixed root step is a ``/bin/sh -c`` script it built itself.
FIXED_SHELL = "/bin/sh"


def run_fixed(argv: list[str], prompt: str) -> tuple[int, str]:
    """Run Blackbox's OWN fixed root step through the system's pkexec, once: ``(exit code, output)``. Only the
    dashboard's Set up calls it (``setup.elevate``, DEC-355), with a ``/bin/sh -c`` script it built itself.

    WHY no agent-word checks (:func:`refusal`): this command is Blackbox's, never an agent's, and those checks would
    refuse ``/bin/sh`` (it runs other programs). In their place the program must be exactly :data:`FIXED_SHELL`, the
    system's, resolved once and held by root (:func:`program_of`): a shell anything else installed is never run. The
    rest is the agent runner's own (:func:`_through_pkexec`): the system's pkexec, ``/``, no input, the dialog closed
    after :data:`DIALOG_SECONDS`, a session with no polkit agent answering :data:`NO_DIALOG`. *prompt* is the caller's;
    polkit shows its own text with the command line."""
    del prompt
    if not argv or argv[0] != FIXED_SHELL:
        return REFUSED, f"Blackbox runs only its own {FIXED_SHELL} step this way: nothing was run."
    shell = program_of(FIXED_SHELL)
    if not shell:
        return REFUSED, f"{FIXED_SHELL} is not the system's (root's, in {SYSTEM_PATH}): nothing was run."
    pkexec = system_pkexec()
    if not pkexec:
        return REFUSED, f"This machine has no system pkexec (root's, set-user-id, at {', '.join(PKEXEC_PLACES)}): nothing was run."
    return _through_pkexec(pkexec, shell, argv[1:])


__all__ = ["ADMIN_LOG_NOTE", "CANCELLED_WORDS", "CONFIRM_PROGRAM", "DIALOG_SECONDS", "FIXED_SHELL", "KEEP_CWD_SINCE", "MAX_OUTPUT", "NO_DIALOG", "PKEXEC_PLACES", "PLAIN_CONFIRM", "REFUSED", "RUN_SECONDS", "SYSTEM_ENV", "SYSTEM_PATH", "TIMED_OUT", "admin_dialog_cancelled", "admin_refusal", "confirm_program", "pkexec_version", "program_of", "refusal", "run_as_admin", "run_fixed", "system_pkexec"]
