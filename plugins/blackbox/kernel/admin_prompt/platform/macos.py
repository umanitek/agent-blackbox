"""macOS's half of :mod:`kernel.admin_prompt`: running one command as an administrator FOR an agent (sandbox
permission ``admin-commands``, the agent's ``sudo``; DEC-257; the go-between ``brokered.admin`` decides whether it may): :func:`run_as_admin`, through
AppleScript's ``do shell script … with administrator privileges``, whose dialog is the system's own password
dialog. WHY it is safe to hand it an agent's words:
- the command line and the prompt reach AppleScript as ARGUMENTS (``on run argv``), never inside the script text,
  so no quote or ``&`` in them can become AppleScript;
- the command line is ``shlex.join(argv)``: ``do shell script`` hands it to ``/bin/sh``, which reads each word
  back exactly as given;
- refused before anything runs (:func:`admin_refusal`): a first word that is an option (``sudo -u``, ``-s``,
  ``-E``), a shell assignment (``NAME=value``: a library to preload, the kernel list's rule too), and any character the dialog would not show as
  itself (a control, a new line, a direction mark, a zero-width or odd space: ``kernel.display_safety.show_hidden``),
  in the command or the prompt, and a command or prompt too long for the dialog to show whole. The person approves
  exactly what they read.
- the first word is a SYSTEM program (K2): one in :data:`SYSTEM_FOLDERS`, held by root, named by itself or by its
  full path, and the line runs its resolved full path. So a shell builtin (``command``, ``exec``, ``eval``, ``.``) is
  never reached, and a link the agent re-points while the dialog waits changes nothing. Which programs are never run
  is the kernel's ONE list (``kernel.admin_programs.refused_program``, LES-137: ``sudo``, ``env``, the builtins, and
  any of them behind a pass-through like ``nice`` or ``xargs``), asked of the words as given and of the resolved
  program.
- it always runs in ``/`` (K3, the same rule as Linux): never in the agent's folder, where a plain name that does
  not exist yet (``tee out``, ``cp /etc/x backup``) could be planted as a link while the dialog waits, and root
  would write through it. Every value the command is given (each word, a value after ``=`` or after any letter of a
  short option group) is judged WHERE THE COMMAND FINDS IT, in ``/``: one that exists must be held by root (a file
  or a folder; the agent could change it, or swap what is inside, before or while root uses it), and one that does
  not exist yet must sit under a folder held by root (the agent could make it, or a link, after the person's yes).
  A relative word that names something in the asker's folder (or ``.``, ``./x``, ``../x``) is refused: in ``/`` it
  would name another file than the person read, so the request names it by its full path. A plain word (``-y``,
  ``install``, ``system/x``) names nothing in ``/`` and passes. Held by root means the path, the one it resolves
  to and every folder above each belong to root, no one else may write them, and no ACL entry lets anyone
  (:func:`_acl_allows`). WHY refuse, not pin by hash: a hash taken at the ask can not close the window before root
  opens the file, and a root-owned copy needs root before the dialog. Residual: a program that reads files by
  itself from places it chooses still reads them as root; the person reads the whole command.
Usage::

    run_as_admin(["chown", "-R", "root", "/Library/Thing"], "Blackbox: Codex wants …", folder="/Users/me/proj")   # (exit code, output)
    run_fixed(["/bin/sh", "-c", script, ...], "Blackbox wants to install …")   # Blackbox's own command (setup.elevate only)
"""
from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path
from typing import Optional

from ...admin_programs import refused_program
from ...display_safety import show_hidden

OSASCRIPT = "/usr/bin/osascript"
#: Where macOS installs sudo.
SUDO_PLACES = ("/usr/bin/sudo",)
MAX_OUTPUT_CHARS = 64 * 1024
#: How long the system's dialog waits for the person (long enough to read it and type their password); a dialog
#: nobody answers is then closed (osascript is stopped), and the command may not have run.
DIALOG_SECONDS = 300
ADMIN_TIMEOUT_SECONDS = DIALOG_SECONDS
#: The most characters the dialog shows whole: the go-between's own limit (``brokered.admin.MAX_COMMAND_CHARS``),
#: kept here too so no caller can hand the dialog more.
MAX_ADMIN_COMMAND_CHARS = 600
MAX_ADMIN_PROMPT_CHARS = 1000
#: The folders a system program is found in (root's own PATH for ``do shell script``), held by root on every Mac.
SYSTEM_FOLDERS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
#: Where the command runs, whatever the asker's folder (K3).
RUN_FOLDER = "/"
#: ACL permissions that let someone change a file or what a folder holds.
ACL_WRITES = frozenset({"write", "append", "writeattr", "writeextattr", "writesecurity", "chown", "delete", "add_file",
                        "add_subdirectory", "delete_child"})
_ACL_TYPE_EXTENDED = 0x00000100
#: What the refusal of a first word that is not a system program says, before the word.
NOT_SYSTEM = ("runs only a system program (in /usr/bin, /bin, /usr/sbin or /sbin, held by root) as an administrator "
              "for an agent; not")
#: What the refusal of a relative value says, after it.
RELATIVE = "is relative, and the command runs in /: give its full path"
#: What the refusal of a path the agent could still create says, before the path.
NOT_YET = "names a path that does not exist yet in a folder the agent can write, so the agent could make it after your yes"
#: What the refusal of a file or folder the agent could change says, before the path.
CHANGEABLE = ("names a file or folder the agent can change, so it is not run as an administrator for an agent (run it "
              "yourself, or put it where only an administrator can change it)")
#: The exit code of a request refused before anything ran (as a shell says "can not execute").
NOT_RUN = 126


def admin_command_lines(admin: bool = True) -> list[str]:
    """``osascript`` running the command (argument 1) with the dialog's text (argument 2): append both to run it.
    *admin* False drops the administrator rights (the live test, which proves the arguments stay arguments)."""
    run = "do shell script (item 1 of argv)" + (" with prompt (item 2 of argv) with administrator privileges" if admin else "")
    return [OSASCRIPT, "-l", "AppleScript", "-e", "on run argv", "-e", run, "-e", "end run"]


def _folder_refusal(folder: object) -> str:
    """Why *folder* can not be where an administrator's command runs, or "" when it can."""
    if not isinstance(folder, str) or not folder.startswith("/"):
        return "the working folder must be an absolute folder"
    if show_hidden(folder, limit=len(folder)) != folder:
        return "the working folder holds characters the dialog would not show as themselves"
    if os.path.realpath(folder) != folder or not os.path.isdir(folder):
        return f"the working folder must be one existing folder in its own spelling ({os.path.realpath(folder)})"
    return ""


def _acl_allows(path: str) -> bool:
    """True when an ACL entry on *path* (the link itself, not its target) allows anyone a write-like permission
    (:data:`ACL_WRITES`); a deny entry (a home folder's ``everyone deny delete``) grants nothing."""
    import ctypes   # WHY here: only an administrator command reads ACLs
    libc = ctypes.CDLL(None, use_errno=True)
    libc.acl_get_link_np.restype, libc.acl_get_link_np.argtypes = ctypes.c_void_p, [ctypes.c_char_p, ctypes.c_int]
    libc.acl_to_text.restype, libc.acl_to_text.argtypes = ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_void_p]
    libc.acl_free.argtypes = [ctypes.c_void_p]
    acl = libc.acl_get_link_np(os.fsencode(path), _ACL_TYPE_EXTENDED)
    if not acl:
        return False
    text = libc.acl_to_text(acl, None)
    entries = (ctypes.string_at(text).decode("utf-8", "replace") if text else "").splitlines()
    for pointer in (text, acl):
        if pointer:
            libc.acl_free(pointer)
    # An entry is "kind:id:name:number:allow|deny:perm,perm"; the header line starts with "!#acl".
    return any(fields[-2] == "allow" and ACL_WRITES & set(fields[-1].split(","))
               for fields in (entry.split(":") for entry in entries) if len(fields) >= 3)


def _held_by_root(path: str) -> bool:
    """True when *path*, and the file it resolves to, and every folder above each, belong to root, no one else may
    write them, and no ACL entry lets anyone write them."""
    for spelling in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):
        levels = [spelling, *map(str, Path(spelling).parents)]
        for level in levels:
            try:
                found = os.lstat(level) if level == spelling else os.stat(level)
            except OSError:
                return False
            if found.st_uid != 0 or found.st_mode & 0o022 or _acl_allows(level):
                return False
    return True


def program_of(name: str) -> str:
    """The resolved full path of the system program *name* names (by itself: found in :data:`SYSTEM_FOLDERS`; or by
    its full path), when it is a file in one of those folders, runnable and held by root; or "" (K2)."""
    if "/" in name:
        candidates = [name] if name.startswith("/") else []
    else:
        candidates = [os.path.join(folder, name) for folder in SYSTEM_FOLDERS]
    folders = {os.path.realpath(folder) for folder in SYSTEM_FOLDERS}
    for path in candidates:
        real = os.path.realpath(path)
        if os.path.dirname(real) in folders and os.path.isfile(real) and os.access(real, os.X_OK) and _held_by_root(real):
            return real
    return ""


def _values(words: list[str]) -> list[str]:
    """Every value *words* hand the command: each word, what follows an ``=``, and what follows any letter of a short
    option group (``-sfx.sh``: a value may follow any letter)."""
    values = []
    for word in words:
        values.append(word)
        if word.startswith("-") and "=" in word:
            values.append(word.split("=", 1)[1])
        elif word.startswith("-") and not word.startswith("--") and len(word) > 2:
            values += [word[index:] for index in range(2, len(word))]
    return [value for value in values if value]


def _value_refusal(value: str, folder: str) -> str:
    """Why *value* can not be handed to a command run as root in / for an agent asking from *folder*, or ""."""
    if value in (".", "..") or value.startswith(("./", "../")) or (
            not value.startswith("/") and os.path.lexists(os.path.join(folder, value))):
        return f"{value} {RELATIVE}"
    place = os.path.join(RUN_FOLDER, value)   # where the command, run in /, finds it
    if os.path.lexists(place):
        return "" if _held_by_root(place) else f"{CHANGEABLE}: {place}"
    above = os.path.dirname(os.path.abspath(place))
    while not os.path.lexists(above):
        above = os.path.dirname(above)
    return "" if _held_by_root(above) else f"{NOT_YET}: {place}"


def admin_refusal(argv: object, prompt: object, folder: str = "/") -> str:
    """Why *argv* is not run as an administrator in / for an agent asking from *folder*, with *prompt* (see the module
    doc), or "" when it may be."""
    if not isinstance(argv, list) or not argv or not all(isinstance(word, str) and word for word in argv) or not isinstance(prompt, str):
        return "one command, as words, and the dialog's text"
    if argv[0].startswith("-"):
        return "sudo's own options (another user, a shell, the environment) are not run for an agent"
    refused = refused_program(argv)
    program = program_of(argv[0]) if not refused else ""
    if not refused and not program:
        return f"{NOT_SYSTEM} {argv[0]}"
    refused = refused or refused_program([program, *argv[1:]])
    if refused.endswith("=value"):
        return "a first word NAME=value is a shell assignment, not a program; it is not run as an administrator"
    if refused:
        return f"{refused} is not run as an administrator for an agent"
    line = shlex.join([program, *argv[1:]])
    for text, limit in ((line, MAX_ADMIN_COMMAND_CHARS), (prompt, MAX_ADMIN_PROMPT_CHARS)):
        if show_hidden(text, limit=len(text)) != text:
            return "the command holds characters the dialog would not show as themselves"
        if len(text) > limit:
            return f"longer than {limit} characters, too long for the dialog to show whole"
    for value in _values(argv[1:]):
        refusal = _value_refusal(value, folder)
        if refusal:
            return refusal
    return ""


def run_as_admin(argv: list[str], prompt: str, folder: Optional[str] = None) -> tuple[int, str]:
    """Runs *argv* as an administrator, in /, for an agent asking from *folder* (the folder its relative words are
    read against, to refuse them), once the person types their password in the system's dialog showing *prompt*;
    ``(exit code, output)``. Refused requests run nothing (:data:`NOT_RUN`); a cancelled dialog is osascript's own
    error (-128: :func:`admin_dialog_cancelled`)."""
    asker = RUN_FOLDER if folder is None else folder
    refusal = _folder_refusal(asker) or admin_refusal(argv, prompt, asker)
    if refusal:
        return NOT_RUN, f"blackbox: {refusal}"
    return _through_dialog([program_of(argv[0]), *argv[1:]], prompt)


def _through_dialog(argv: list[str], prompt: str) -> tuple[int, str]:
    """Runs the checked *argv* in :data:`RUN_FOLDER` through the system's administrator dialog showing *prompt*: the
    line and the prompt are osascript's ARGUMENTS (``on run argv``), never script text; ``(exit code, output)``."""
    env = {"HOME": os.path.expanduser("~"), "USER": os.environ.get("USER", ""), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    line = f"cd {RUN_FOLDER} && {shlex.join(argv)}"
    try:
        done = subprocess.run([*admin_command_lines(), line, prompt], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", env=env, timeout=DIALOG_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        # WHY "may not have run", never "nothing ran": osascript is stopped, but a root shell the person approved
        # just before the wait ended may already be running (review CR2); the caller checks the real state.
        return 124, (f"blackbox: nobody answered the password dialog within {DIALOG_SECONDS} seconds and it was closed; "
                     "the command may not have run, or may have started just before: check what it was to do")
    return done.returncode, (done.stdout + done.stderr)[:MAX_OUTPUT_CHARS]

#: The one program :func:`run_fixed` runs, by this exact path: Blackbox's own command is a script for it.
FIXED_SHELL = "/bin/sh"


def fixed_refusal(argv: object, prompt: object) -> str:
    """Why :func:`run_fixed` would not run *argv* with *prompt*, or "" when it would."""
    if not isinstance(argv, list) or not argv or not all(isinstance(word, str) and "\0" not in word for word in argv):
        return "one command, as words"
    if argv[0] != FIXED_SHELL:
        return f"runs only {FIXED_SHELL} by its full path, not {argv[0]}"
    if not _held_by_root(FIXED_SHELL):
        return f"{FIXED_SHELL} is not held by root here, so it is not run as an administrator"
    if not isinstance(prompt, str) or not prompt:
        return "the dialog's text is missing"
    if show_hidden(prompt, limit=len(prompt)) != prompt:
        return "the dialog's text holds characters the dialog would not show as themselves"
    if len(prompt) > MAX_ADMIN_PROMPT_CHARS:
        return f"the dialog's text is longer than {MAX_ADMIN_PROMPT_CHARS} characters, too long to show whole"
    return ""


def run_fixed(argv: list[str], prompt: str) -> tuple[int, str]:
    """Runs Blackbox's OWN fixed command *argv* (``["/bin/sh", "-c", script, ...]``, built by ``setup.elevate`` and by
    nothing an agent says) as an administrator, in /, once the person types their password in the system's dialog
    showing *prompt*; ``(exit code, output)`` (DEC-355). Only ``setup.elevate`` calls it.

    WHY without :func:`admin_refusal`'s checks: they judge an AGENT's words (a system program, no shell, every value
    held by root) and would refuse ``/bin/sh`` and the helper's download folder; what keeps this safe is that the
    caller builds every word itself. Still: only :data:`FIXED_SHELL`, held by root, by that exact path; the prompt
    must be shown whole and honestly; the line and the prompt reach AppleScript as arguments; a dialog nobody
    answers is closed after :data:`DIALOG_SECONDS` (exit 124: the command MAY not have run; a root shell approved just
    before may still run, so the caller checks the real state). A refused request runs nothing (:data:`NOT_RUN`); a cancel reads
    as :func:`admin_dialog_cancelled`."""
    refusal = fixed_refusal(argv, prompt)
    if refusal:
        return NOT_RUN, f"blackbox: {refusal}"
    return _through_dialog(argv, prompt)

#: The exit code osascript ends with when its script raised an error, the person's cancel included.
OSASCRIPT_ERROR = 1
#: AppleScript's "User canceled." error number, which osascript prints last, as ``(-128)``, when the person closes the
#: password dialog without typing it. WHY the number and not the words: the words follow the Mac's language.
CANCELLED = "(-128)"


def admin_dialog_cancelled(code: int, output: str) -> bool:
    """Whether :func:`run_as_admin`'s or :func:`run_fixed`'s ``(code, output)`` says the person cancelled the password dialog (nothing ran).

    osascript ends a failed ``do shell script`` with the error's number in brackets: a command that ran and failed
    ends ``(<its exit code>)``, 0 to 255, so only the dialog's own cancel ends ``(-128)``. A refusal (:data:`NOT_RUN`), a
    timeout (124) or an output cut at :data:`MAX_OUTPUT_CHARS` (its end is not osascript's) is never a cancel."""
    return (code == OSASCRIPT_ERROR and isinstance(output, str) and len(output) < MAX_OUTPUT_CHARS
            and output.rstrip().endswith(CANCELLED))

__all__ = [
    "ACL_WRITES",
    "ADMIN_TIMEOUT_SECONDS",
    "CANCELLED",
    "CHANGEABLE",
    "DIALOG_SECONDS",
    "FIXED_SHELL",
    "MAX_ADMIN_COMMAND_CHARS",
    "MAX_ADMIN_PROMPT_CHARS",
    "NOT_RUN",
    "NOT_SYSTEM",
    "NOT_YET",
    "OSASCRIPT",
    "OSASCRIPT_ERROR",
    "RELATIVE",
    "RUN_FOLDER",
    "SYSTEM_FOLDERS",
    "admin_command_lines",
    "admin_dialog_cancelled",
    "admin_refusal",
    "fixed_refusal",
    "program_of",
    "run_as_admin",
    "run_fixed",
]
