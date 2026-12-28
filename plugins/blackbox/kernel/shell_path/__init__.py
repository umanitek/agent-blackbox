"""A folder Blackbox puts FIRST on the person's PATH, through one marked block in their shell
startup files — and takes out again (File Shield's agent launchers; ``blackbox uninstall``).

The block is Blackbox's only edit of a file it does not own, so it is fenced by two marker lines.
It is first written at the end of the file, and it puts the folder first AGAIN before every prompt
(zsh ``precmd_functions``, bash ``PROMPT_COMMAND``): a PATH line the person adds further down — nvm,
Homebrew — can not put the real agent program ahead of Blackbox's launcher, so the block never has
to stay last and the person's file is never rewritten to move it (KI-540, E2E full5 2026-11-22).
Adding twice changes nothing; removing takes out exactly the fenced lines and leaves the person's
own lines as they were.

Files: ``~/.zshrc`` and ``~/.zshenv`` (created when missing: macOS's default shell; ``.zshenv`` is
read by every zsh, interactive or not) and, when they exist, ``~/.bashrc`` and ``~/.bash_profile``.
What each way of starting an agent gets is :func:`coverage`.

Only REGULAR files are read, written or removed (security review G1): with the files open to agents
(DEC-261), an agent can replace ``~/.zshrc`` with a link — to a hook config, a FIFO, a dangling path —
and a write through it would land outside the sandbox. A link is never followed (:func:`links` names it
for a HIGH record); a file is read without following and only when it is a regular file of at most
:data:`MAX_FILE_BYTES`, and written by temp file + rename, keeping its mode.

The block holds only while nothing AFTER it can undo it (DEC-265, BB-107): a line that aliases or
redefines an agent's command, clears the prompt hook, sets ``ZDOTDIR`` or changes PATH makes
:func:`intact` False, and :func:`add` moves the block back to the end, every line of the person's as it
was. :func:`damage` says what is wrong in each file and how loud to be.

Guarding the block (KI-535, E2E full4 2026-11-22: a sandboxed agent appended to ``~/.zshrc`` and so
could have deleted the block, sending every later agent outside the sandbox): every file a shell
reads at start (:data:`STARTUP_FILES`) is closed to writes inside the agent sandbox, a file that
holds the block is one of Blackbox's guarded places for every agent (only the person's own lines
stay editable, :func:`section`), and :func:`intact` lets File Shield put a removed or changed block
back at once.

Usage::

    add(Path("~/.hermes/blackbox/agent-bin").expanduser())   # files changed
    remove()                                                 # files changed
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .. import agent_hosts, constants
from ..bounded_files import ChangedMeanwhile, atomic_write, maybe_unfinished, read_bytes, read_small_text, replace_as_read
from ..linear_search import AnyOf, Chain

BEGIN = "# >>> Blackbox agent sandbox >>> (managed by Blackbox — `blackbox uninstall` removes it)"
END = "# <<< Blackbox agent sandbox <<<"
#: ``.zshrc`` for interactive zsh; ``.zshenv`` for EVERY zsh — ``zsh -c``, a zsh script, an SSH
#: command (``ssh mac 'claude -p …'``), cron with zsh — which reads no ``.zshrc``. WHY: real headless
#: runs started that way got the agent's real program and hooks only (test VM, 2026-11-22).
#: ``.zprofile`` for every LOGIN zsh: ``zsh -lc`` (an IDE's task, a tool that starts an agent) reads /etc/zprofile
#: (macOS's path_helper, which puts the system folders first) and ~/.zprofile (Homebrew's shellenv) AFTER .zshenv
#: and no .zshrc, so only a block there puts the launchers first again (BB-111, live on the test VM 2026-12-21).
ALWAYS = (".zshrc", ".zshenv", ".zprofile")
#: ``.zlogin`` / ``.bash_login``: read by login shells after the others, when the person has one. NOT ``.profile``:
#: /bin/sh reads it too and can not parse the block's zsh line (a POSIX-only block for it is separate work).
IF_PRESENT = (".bashrc", ".bash_profile", ".zlogin", ".bash_login")
from .start_files import FISH_START_FILE as FISH_START_FILE, STARTUP_FILES as STARTUP_FILES   # the one list (G2, K7)
from .start_files import linked_start_files as linked_start_files, shell_start_files as shell_start_files
#: The largest startup file read (a larger one is not read: never acted on, and reported).
MAX_FILE_BYTES = 1024 * 1024


def _kind(path: Path) -> str:
    """"missing", "regular", "link" or "other" (a FIFO, a folder …), never following a link."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "other"
    return "regular" if stat.S_ISREG(mode) else "link" if stat.S_ISLNK(mode) else "other"


def _read(path: Path) -> Optional[str]:
    """*path*'s text ("" when it does not exist), or None when it may not be acted on: a link, not a regular file,
    unreadable or larger than :data:`MAX_FILE_BYTES` (read without following, never blocking on a FIFO)."""
    kind = _kind(path)
    if kind == "missing":
        return ""
    if kind != "regular":
        return None
    text = read_small_text(str(path), MAX_FILE_BYTES, nofollow=True)
    return None if text is None else text.removeprefix("\ufeff")


def read_start_file(path: Path) -> Optional[str]:
    """A shell start file's text the safe way (:func:`_read`): "" when it does not exist, None when it may not be acted
    on (a link, not a regular file, too large)."""
    return _read(path)


def _write(path: Path, text: str, wanted: Callable[[str], str]) -> bool:
    """*wanted* of what *path* holds into it, by one rename that keeps its mode; False when it no longer reads as *text*
    or is still being written (an editor empties it first): the next round looks again. Bytes, and what is no UTF-8
    kept as it is: the file is the person's."""
    try:
        seen = read_bytes(path)
        if _read(path) != text:
            return False
        holds = (seen or b"").decode("utf-8", "surrogateescape")
        replace_as_read(path, wanted(holds).encode("utf-8", "surrogateescape"), seen, follow=False)
    except ChangedMeanwhile:
        return False
    return True


def _files(home: Path) -> list[Path]:
    """The files :func:`add` keeps the block in: :data:`ALWAYS`, and :data:`IF_PRESENT` that exist (a link too, to
    be reported, never followed)."""
    return [home / name for name in ALWAYS] + [home / name for name in IF_PRESENT if _kind(home / name) != "missing"]


def without_block(text: str) -> str:
    """Startup-file *text* with the block's lines (markers included) taken out, every other line as it was."""
    out, inside, held = [], False, []
    for line in text.splitlines(keepends=True):
        if line.rstrip("\n") == BEGIN:
            inside, held = True, []
            continue
        if inside:
            inside = line.rstrip("\n") != END
            held.append(line)
            continue
        out.append(line)
    if inside:   # its end marker is gone: only Blackbox's own lines go, never the person's after them
        out += [line for line in held if FUNCTION not in line and "/agent-bin" not in line]
    return "".join(out)


#: The shell function the block defines and hooks before every prompt.
FUNCTION = "_blackbox_agent_path"


def block(folder: Path) -> str:
    """The fenced lines that put *folder* first on PATH now and again before every prompt, in zsh
    and in bash alike (one text: the file may be read by either)."""
    quoted = str(folder).replace('"', '\\"')
    return (f"{BEGIN}\n"
            f"{FUNCTION}() {{ case \":$PATH:\" in \":{quoted}:\"*) ;; *) PATH=\"{quoted}:$PATH\"; export PATH ;; esac; }}\n"
            f"{FUNCTION}\n"
            f"if [ -n \"$ZSH_VERSION\" ]; then precmd_functions=(${{precmd_functions:#{FUNCTION}}} {FUNCTION}); "
            f"elif [ -n \"$BASH_VERSION\" ]; then case \";$PROMPT_COMMAND;\" in *\";{FUNCTION};\"*) ;; "
            f"*) PROMPT_COMMAND=\"{FUNCTION}${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}\" ;; esac; fi\n"
            f"{END}\n")


def _legacy_block(folder: Path) -> str:
    """The block as Blackbox wrote it before it re-asserted itself (FIX-0297): replacing it is an
    upgrade, never a restoration the person must be told about."""
    quoted = str(folder).replace('"', '\\"')
    return f"{BEGIN}\ncase \":$PATH:\" in *\":{quoted}:\"*) ;; *) export PATH=\"{quoted}:$PATH\" ;; esac\n{END}\n"


#: A line that could take an agent command away from Blackbox's launcher or switch the block off:
#: PATH itself, the prompt hooks, another startup folder, the shell's command cache, Blackbox's
#: own words — and an alias, function or unset of an agent's command (built below).
#: What moves PATH: PATH itself, and a line that sets it out of sight — ``eval "$(brew shellenv)"``, path_helper, a
#: sourced env file (``. ~/.cargo/env``, ``. ~/.local/bin/env``) (BB-111).
_PATH_MOVERS = (r"\bPATH\b", r"\bpath\s*[+=(]", r"\beval\b", r"^[ \t]*(?:source|\.)[ \t]")   # one line: never \s* across lines
_UNDOES_ALWAYS = (*_PATH_MOVERS, r"precmd", r"PROMPT_COMMAND", r"add-zsh-hook", r"ZDOTDIR",
                  r"\bhash\b", r"\brehash\b", r"blackbox", r"agent-bin", FUNCTION)
_AGENT_COMMANDS = sorted({command for host in agent_hosts.HOSTS for command in host.commands} | {"cursor", "windsurf"})
_AGENT_COMMAND = r"\b(?:" + "|".join(map(re.escape, _AGENT_COMMANDS)) + ")"
_UNDOES = AnyOf(*_UNDOES_ALWAYS, _AGENT_COMMAND + r"\s*\(\s*\)",
                Chain(r"\b(?:alias|unalias|unset|unfunction|function|builtin|command|disable)\b", r"[^#\n]", _AGENT_COMMAND + r"\b",
                      flags=re.IGNORECASE), flags=re.IGNORECASE)


#: Of those, all but what only moves PATH (an installer's line, notice level when it follows the block): high.
_LOUD = AnyOf(*(pattern for pattern in _UNDOES_ALWAYS if pattern not in _PATH_MOVERS),
              _AGENT_COMMAND + r"\s*\(\s*\)",
              Chain(r"\b(?:alias|unalias|unset|unfunction|function|builtin|command|disable)\b", r"[^#\n]", _AGENT_COMMAND + r"\b",
                    flags=re.IGNORECASE), flags=re.IGNORECASE)


def undoing_lines(added: str, before: str = "") -> list[str]:
    """The lines of *added* (a startup file's new text) that could undo the block, leaving out
    comments and any line already in *before* (an edit that keeps the person's PATH line as it was
    is not a new risk). Empty answer: the added text can not send an agent round the launcher."""
    kept = {line.strip() for line in before.splitlines()}
    return [line for line in added.splitlines()
            if line.strip() and not line.lstrip().startswith("#") and line.strip() not in kept and _UNDOES.search(line)]


#: The startup files Blackbox created for its block, one absolute path a line, under Blackbox's
#: home: :func:`remove` deletes such a file when nothing but the block was left in it, and never a
#: file the person had, even an empty one (FIX-0582).
CREATED_RECORD = "shell-files-created"
_MAX_RECORD_BYTES = 16384


def _created() -> set[str]:
    text = read_small_text(str(constants.blackbox_home() / CREATED_RECORD), _MAX_RECORD_BYTES) or ""
    return {line for line in text.splitlines() if line}


def _write_created(paths: set[str]) -> None:
    record = constants.blackbox_home() / CREATED_RECORD
    if paths:
        atomic_write(record, "".join(f"{path}\n" for path in sorted(paths)))
    else:
        record.unlink(missing_ok=True)


def after_block(text: str) -> str:
    """What follows Blackbox's block in *text* ("" when it holds none)."""
    start = text.find(BEGIN)
    end = text.find(END, start) if start >= 0 else -1
    return text[end + len(END):] if end >= 0 else ""


#: Files read only by an INTERACTIVE shell: the block puts its folder first again before every prompt there, so a
#: PATH line after it is the person's own (KI-540); in the others (``zsh -c`` reads .zshenv, ``bash -lc`` reads
#: .bash_profile) nothing re-asserts it, so a PATH line after the block undoes it.
INTERACTIVE_ONLY = (".zshrc", ".bashrc")


def _undoing_after(text: str, name: str) -> list[str]:
    """The lines after the block in file *name*'s *text* that could undo it (see :data:`INTERACTIVE_ONLY`)."""
    lines = undoing_lines(after_block(text))
    return [line for line in lines if _LOUD.search(line)] if name in INTERACTIVE_ONLY else lines


def _holds(text: str, wanted: str, name: str) -> bool:
    """The block is there exactly once, as Blackbox wrote it, and nothing after it could undo it."""
    return _holds_exactly(text, wanted) and not _undoing_after(text, name)


def add(folder: Path, home: Optional[Path] = None) -> list[Path]:
    """Puts the block for *folder* at the END of each startup file — again, when a line after it could undo it;
    answers the files changed. A file that may not be acted on (a link, not a regular file) is left alone."""
    home = home or Path.home()
    changed, wanted_block, was_there = [], block(folder), present(home)
    for path in _files(home):
        text = _read(path)
        if text is None or _holds(text, wanted_block, path.name) or (was_there and maybe_unfinished(path)):
            continue   # never through a link; a whole block nothing undoes stays; one emptied just now is looked at again
        if _with_block(text, wanted_block) != text:
            missing = _kind(path) == "missing"
            if missing:
                _write_created(_created() | {str(path)})
            if _write(path, text, lambda holds: _with_block(holds, wanted_block)):
                changed.append(path)
            elif missing:   # the person's program made it first
                _write_created(_created() - {str(path)})
    return changed


def _with_block(text: str, wanted_block: str) -> str:
    base = without_block(text)
    return base + ("" if not base or base.endswith("\n") else "\n") + wanted_block


def remove(home: Optional[Path] = None) -> list[Path]:
    """Takes the block out of every startup file that holds it; answers the files changed."""
    home = home or Path.home()
    changed, created = [], _created()
    for name in ALWAYS + IF_PRESENT:
        path = home / name
        text = _read(path)
        if not text:
            continue   # missing, empty, or not a regular file: never acted on through a link
        cleaned = without_block(text)
        if cleaned != text and not cleaned.strip() and str(path) in created:
            path.unlink()   # Blackbox made it for its block, and only the block was in it
            changed.append(path)
        elif cleaned != text:
            if _write(path, text, without_block):
                changed.append(path)
        created.discard(str(path))
    _write_created(created)
    return changed


def present(home: Optional[Path] = None) -> bool:
    """True when a startup file holds Blackbox's block."""
    home = home or Path.home()
    return any(BEGIN in (_read(home / name) or "") for name in ALWAYS + IF_PRESENT)


def holding(home: Optional[Path] = None) -> list[Path]:
    """The startup files that hold Blackbox's block now."""
    home = home or Path.home()
    return [home / name for name in ALWAYS + IF_PRESENT if BEGIN in (_read(home / name) or "")]


def section(text: str) -> str:
    """The block's lines in startup-file *text* (markers included), or "" when it holds none."""
    start = text.find(BEGIN)
    if start < 0:
        return ""
    end = text.find(END, start)
    return text[start:] if end < 0 else text[start:end + len(END)]


def _holds_exactly(text: str, wanted: str) -> bool:
    return text.count(BEGIN) == 1 and text.count(END) == 1 and section(text) + "\n" == wanted


def intact(folder: Path, home: Optional[Path] = None) -> bool:
    """True when every file :func:`add` writes is a regular file holding the block for *folder* exactly once, byte
    for byte as Blackbox wrote it, with nothing after it that could undo it (a harmless line the person adds after
    it is theirs, KI-540). Measured, never read back from a saved state (LES-166); costs a few small reads."""
    home = home or Path.home()
    wanted = block(folder)
    return all((text := _read(path)) is not None and _holds(text, wanted, path.name) for path in _files(home))


@dataclass(frozen=True)
class Damage:
    """What is wrong with the block in one file: *kind* "link" (never followed), "unreadable" (not a regular file,
    or too large), "missing", "changed" or "after" (a line after it could undo it: *lines*, at most
    :data:`MAX_DAMAGE_LINES`); *severity* "high", or "medium" for PATH lines only after the block (an installer's,
    in a file a non-interactive shell reads)."""

    path: Path
    kind: str
    severity: str
    lines: tuple[str, ...] = ()


MAX_DAMAGE_LINES = 20


def damage(folder: Path, home: Optional[Path] = None) -> list[Damage]:
    """Every file whose block is not as :func:`intact` wants it, with what is wrong (:class:`Damage`)."""
    home = home or Path.home()
    wanted, found = block(folder), []
    for path in _files(home):
        kind, text = _kind(path), _read(path)
        if kind == "link":
            found.append(Damage(path, "link", "high"))
        elif text is None:
            found.append(Damage(path, "unreadable", "high"))
        elif not _holds_exactly(text, wanted):
            found.append(Damage(path, "changed" if BEGIN in text else "missing", "high"))
        elif lines := _undoing_after(text, path.name):
            loud = any(_LOUD.search(line) for line in lines)
            found.append(Damage(path, "after", "high" if loud else "medium", tuple(lines[:MAX_DAMAGE_LINES])))
    return found


def links(home: Optional[Path] = None) -> list[Path]:
    """The startup files Blackbox keeps its block in that are links now (never followed: the caller raises HIGH)."""
    home = home or Path.home()
    return [home / name for name in ALWAYS + IF_PRESENT if _kind(home / name) == "link"]


def upgradable(folder: Path, home: Optional[Path] = None) -> bool:
    """True when every file holding a block holds an OLDER whole block for *folder* (Blackbox's own
    earlier text): writing the current one is an upgrade, not a restoration."""
    home = home or Path.home()
    old, current = _legacy_block(folder), block(folder)
    texts = [text for path in _files(home) if (text := _read(path))]
    # A file already holding the current block (``.zshenv``, added later) is not a removal.
    stale = [text for text in texts if not _holds_exactly(text, current)]
    return bool(stale) and all(_holds_exactly(text, old) for text in stale)


#: How each way of starting an agent reaches the launcher folder (see :func:`coverage`).
LAUNCH_MODES = (
    ("interactive zsh or bash (a terminal window)", (".zshrc", ".bashrc", ".bash_profile")),
    ("zsh run without a terminal (zsh -c, a zsh script, an SSH command, cron with zsh)", (".zshenv",)),
    # the LAST of these a login shell reads decides (see LAST_READ)
    ("a login zsh without a terminal (zsh -lc: an IDE's task, a tool that starts an agent)", (".zlogin", ".zprofile")),
    ("a program started by one of those (an IDE's terminal, a script run from a terminal)", (".zshrc", ".zshenv")),
)
#: The launch modes whose files are listed read-last first: the first that exists must hold the block (BB-111).
LAST_READ = frozenset(launch for launch, files in LAUNCH_MODES if launch.startswith("a login zsh"))
#: Ways Blackbox can not reach without changing the system: they never read a startup file.
UNCOVERED_MODES = ("/bin/sh or bash scripts started outside a terminal, launchd jobs, and apps that start an agent "
                   "with their own PATH: they run the agent's real program, with Blackbox's hooks only",)


def coverage(folder: Path, home: Optional[Path] = None) -> list[dict[str, object]]:
    """For each way of starting an agent: whether the launcher folder is first on PATH for it now.
    ``[{"launch": words, "covered": bool, "how": the startup file that does it, or why not}]``."""
    home = home or Path.home()
    wanted = block(folder)
    whole = {name for name in ALWAYS + IF_PRESENT if _holds(_read(home / name) or "", wanted, name)}
    rows: list[dict[str, object]] = []
    for launch, files in LAUNCH_MODES:
        found = [name for name in files if name in whole]
        if launch in LAST_READ:   # only the file read last counts: one after it may undo the block
            last = next((name for name in files if _kind(home / name) != "missing"), files[-1])
            found = [last] if last in whole else []
        rows.append({"launch": launch, "covered": bool(found),
                     "how": f"~/{found[0]} puts the launchers first" if found else f"no Blackbox block in {', '.join('~/' + n for n in files)}"})
    rows += [{"launch": launch, "covered": False, "how": "never reads a startup file"} for launch in UNCOVERED_MODES]
    return rows
