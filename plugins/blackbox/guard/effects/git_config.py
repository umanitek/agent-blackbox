"""A repository's git settings watched for new keys that run code later (DEC-218).

WHY: inside the agent sandbox the repository's own ``.git/config`` stays writable (agents add remotes and branch
tracking), and the hooks refuse only the ``git config`` COMMAND that writes a run-later key (DEC-167). A script —
``python3 build.py`` writing ``core.fsmonitor`` — passes both, and git runs that command as the person at their
next ``git status``, outside every sandbox. So the EFFECT is checked, per settings file of the repository a call
runs in (:func:`settings_files`: ``.git/config``, and for a worktree the SHARED repository's ``config`` its ``.git``
pointer leads to plus its own ``config.worktree``) on the code-running entries of the ONE key list
(``kernel.persistence_places.git_settings.run_later_entries``):

* BEFORE every call the snapshot is taken again. A difference found then happened outside any call — the person,
  or a background process — and is REPORTED, never taken back (review of 553a00021e: a snapshot kept across
  sessions took back the person's own ``core.hooksPath``). :func:`outside_change` is the same judgement for the
  root helper's "settings file changed" events.
* AFTER the call (and at a Hermes session's end) a new or changed entry is the call's: a HIGH finding, taken back —
  the key unset and the values it had put back — with git itself on that file alone (no system or global settings
  read, nothing run). The person's ``startup-items`` permission keeps it, flagged. Every other key stays.

What this can not see (stated): a key written and USED within one call (the call runs git itself); a background
process's write, caught only as an outside change at the next call in that repository or at session end (never
taken back); a repository outside the call's folder and its parents.

The snapshots are the repository list the root helper's watch reads (``$BLACKBOX_HOME/git-config-watch.json``, a
self-protection place): ``{"<real path of a settings file>": [["<key>", "<value>"], ...]}`` — every settings file
Blackbox has seen a call run in, with its code-running entries as last known good.

Pattern: **Memento** — the snapshot of each settings file's code-running entries, restored on a call's change.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Optional

from ...detection import KIND_FLAG_ONLY, Finding
from ...kernel import constants, path_spelling, persistence_places, threat_ids
from ...kernel.bounded_files import atomic_write, read_json_object, read_small_text
from ...kernel.persistence_places import git_settings

logger = logging.getLogger(__name__)

#: The finding's name (``Finding.matched``).
WATCH = "git-config-run-later"
#: Where the snapshots live, in Blackbox's home (a self-protection place).
STATE_FILE = "git-config-watch.json"
#: Bounds: folders climbed to find a repository, bytes of one settings file, repositories remembered.
MAX_CLIMB, MAX_REPOSITORIES = 40, 500
#: A settings file is read WHOLE, as git reads it, up to this (far above any real one). A file over it, or one that
#: can not be read, is a CHANGE — never "nothing to check" (security record 2026-12-14: 300 KB of comments hid a key
#: from a 256 KiB read; LES-PENDING-d0a9dd). Its keys are then read from at most :data:`MAX_VISIBLE_BYTES` to take back.
MAX_CONFIG_BYTES = 16 * 1024 * 1024
MAX_VISIBLE_BYTES = 64 * 1024 * 1024
#: How long the revert's git may take.
GIT_SECONDS = 5


def settings_files(folder: str) -> list[Path]:
    """The git settings files of the repository *folder* is in: ``.git/config`` and ``.git/config.worktree``; for a
    worktree or submodule (its ``.git`` a ``gitdir:`` pointer) the shared repository's ``config`` (through
    ``commondir``) and its own ``config.worktree``. A ``config.worktree`` is listed even before it exists (a call
    may create it). [] outside a repository."""
    current = Path(path_spelling.home_expanded(folder or "."))
    for _ in range(MAX_CLIMB):
        dot_git = current / ".git"
        if dot_git.is_dir():
            return [dot_git / "config", dot_git / "config.worktree"]
        if dot_git.is_file():
            pointer = (read_small_text(str(dot_git), 4096) or "").strip()
            if not pointer.startswith("gitdir:"):
                return []
            git_dir = Path(pointer.removeprefix("gitdir:").strip())
            git_dir = git_dir if git_dir.is_absolute() else current / git_dir
            common = (read_small_text(str(git_dir / "commondir"), 4096) or "").strip()
            shared = (git_dir / common) if common else git_dir
            return list(dict.fromkeys([shared / "config", git_dir / "config.worktree"]))
        if current.parent == current:
            return []
        current = current.parent
    return []


def repository_settings(folder: str) -> Optional[Path]:
    """The repository's main settings file (the shared one for a worktree), or None."""
    files = settings_files(folder)
    return files[0] if files else None


def _entries(settings: Path) -> Optional[frozenset[tuple[str, str]]]:
    """*settings*' code-running entries; none for a file that does not exist; None when it can not be read."""
    if not settings.exists():
        return frozenset()
    text = read_small_text(str(settings), MAX_CONFIG_BYTES)
    return None if text is None else git_settings.run_later_entries(text)


def _state() -> dict[str, list[list[str]]]:
    return read_json_object(constants.blackbox_home() / STATE_FILE) or {}


def _known(key: str) -> Optional[frozenset[tuple[str, str]]]:
    listed = _state().get(key)
    return frozenset(tuple(entry) for entry in listed) if isinstance(listed, list) else None


def _remember(key: str, entries: frozenset[tuple[str, str]]) -> None:
    state = _state()
    state.pop(key, None)
    state[key] = sorted([list(entry) for entry in entries])
    while len(state) > MAX_REPOSITORIES:
        state.pop(next(iter(state)))
    atomic_write(constants.blackbox_home() / STATE_FILE, json.dumps(state, indent=1) + "\n")


def outside_change(path: str) -> list[dict[str, Any]]:
    """The code-running entries settings file *path* gained OUTSIDE any call (the person, a background process,
    the root helper's event): reported — logged and in the audit trail — and made the new snapshot, NEVER taken
    back. ``[{"key", "value_length", "taken_back": False}]``; [] when nothing new. Never raises."""
    try:
        settings = Path(path)
        key, current = os.path.realpath(settings), _entries(settings)
        if current is None:   # could not be read whole: reported, never "nothing new"
            return [{"key": "(the file could not be read in full)", "value_length": 0, "taken_back": False}]
        known = _known(key)
        if known == current:
            return []
        _remember(key, current)
        added = sorted(current - known) if known is not None else []
        found = [{"key": entry_key, "value_length": len(value), "taken_back": False} for entry_key, value in added]
        if found:
            from ... import audit   # the guard's audit trail
            logger.warning("blackbox: %s gained run-later git settings outside any call: %s", key, [each["key"] for each in found])
            audit.record(event="git_config_changed_outside_a_call", detail={"settings": key, "keys": [each["key"] for each in found]})
        return found
    except (OSError, ValueError) as error:
        logger.debug("blackbox: the .git/config snapshot could not be taken: %s", error)
        return []


def before(folder: str) -> list[Finding]:
    """Before EVERY call: each settings file's snapshot taken again (:func:`outside_change`). A key that appeared
    since — outside any agent's call, an agent's leftover background job or the person — is a VISIBLE finding in
    this call's verdict (MEDIUM, flag-only: it never blocks the call it is found in) and is never taken back
    (the review of 648e6c9488). Never raises."""
    return [_outside_finding(settings, entry["key"]) for settings in settings_files(folder) for entry in outside_change(str(settings))]


def _outside_finding(settings: Path, key: str) -> Finding:
    repository = settings.parent.parent if settings.parent.name == ".git" else settings.parent
    where = str(repository).replace(os.path.expanduser("~"), "~", 1)
    return Finding(
        identifier=threat_ids.fileaccess_identifier("effect", WATCH), category="fileaccess", severity="medium",
        title=f"A code-running git setting appeared outside an agent's call: {key} in {where} (not taken back)",
        tool_name="effect", matched=WATCH, evidence=f"{key} in {settings.name} — outside a call, not taken back", confirmed=False,
        source="custom", kind=KIND_FLAG_ONLY, fields={"key": key, "outcome": "outside a call, not taken back"})


def after(folder: str, permissions: Any, tool_name: str = "") -> list[Finding]:
    """After a call (and at a session's end): a finding per code-running entry a settings file of *folder*'s
    repository gained since the snapshot taken before the call — taken back and HIGH, or kept and flagged when
    *permissions* allow ``startup-item``. Never raises."""
    findings: list[Finding] = []
    for settings in settings_files(folder):
        try:
            findings += _after_one(settings, permissions, tool_name)
        except (OSError, ValueError) as error:
            logger.warning("blackbox: the .git/config watch could not look at %s: %s", settings, error)
    return findings


def _visible_entries(settings: Path) -> frozenset[tuple[str, str]]:
    """The code-running entries git itself reads in *settings*, at any size (``git config --file … --list -z``, isolated
    as the take-back is); without git, those in as much of the file as can be read (at most :data:`MAX_VISIBLE_BYTES`)."""
    listed = _git_listed(settings)
    if listed is not None:
        return listed
    try:
        with open(settings, "rb") as handle:
            return git_settings.run_later_entries(handle.read(MAX_VISIBLE_BYTES).decode("utf-8", "replace"))
    except OSError:
        return frozenset()


def _unreadable(settings: Path, known: frozenset[tuple[str, str]], tool_name: str) -> list[Finding]:
    """A settings file that could not be read whole: a CHANGE — a HIGH finding, and every code-running key the readable
    part holds beyond the snapshot taken back. The snapshot stays as it was."""
    added = _visible_entries(settings) - known
    taken_back = bool(added) and _take_back(settings, frozenset(added), known) and _gone(settings, frozenset(added), whole=False)
    keys = ", ".join(sorted({entry_key for entry_key, _value in added})) or "none visible"
    return [Finding(
        identifier=threat_ids.fileaccess_identifier(tool_name or "effect", WATCH), category="fileaccess", severity="high",
        title=(f"A repository's git settings file could not be read in full (over {MAX_CONFIG_BYTES // (1024 * 1024)} MiB or "
               f"unreadable): treated as a change — code-running keys {'taken back' if taken_back else 'not taken back'}: {keys}"),
        tool_name=tool_name or "effect", matched=WATCH, evidence=f"{settings.name} could not be read in full", confirmed=False,
        source="custom", fields={"keys": keys, "outcome": "taken back" if taken_back else "not taken back"})]


def _after_one(settings: Path, permissions: Any, tool_name: str) -> list[Finding]:
    key, current = os.path.realpath(settings), _entries(settings)
    known = _known(key)
    if current is None:   # over the cap or unreadable: a change, never "nothing to check"
        return _unreadable(settings, known or frozenset(), tool_name)
    if known is None or current == known:
        if known is None:
            _remember(key, current)   # first met after the call: its first look is the snapshot (stated)
        return []
    added = current - known
    allowed = bool(added) and bool(permissions is not None and permissions.allowing(persistence_places.STARTUP_ITEM))
    taken_back = bool(added) and not allowed and _take_back(settings, added, known) and _gone(settings, added)
    # Kept (allowed, or git could not take it back: said once, HIGH) — else the file as it is after the take-back.
    _remember(key, (_entries(settings) or known) if taken_back else current)
    return [_finding(tool_name, entry, allowed, taken_back) for entry in sorted(added)]


#: The git the take-back runs: a root-owned binary from this list, resolved once — never whichever ``git`` comes first
#: on the inherited PATH (review of 84b33ff865: a fake ``git`` made the finding say "taken back" while the key stayed).
#: On macOS the Command Line Tools' or Xcode's own binary, never the ``/usr/bin/git`` shim (with the tools missing it
#: opens an install dialog in front of the person: LES-120).
GIT_CANDIDATES = ("/Library/Developer/CommandLineTools/usr/bin/git", "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
                  "/usr/bin/git", "/bin/git")
_resolved_git: list[str] = []


def trusted_git() -> str:
    """The first of :data:`GIT_CANDIDATES` that is a root-owned file no one else may write (its real path too); ""
    when none is. Resolved once per process."""
    if not _resolved_git:
        _resolved_git.append(next((path for path in GIT_CANDIDATES if _root_owned(path)
                                   and (path != "/usr/bin/git" or not _is_macos())), ""))
    return _resolved_git[0]


def _is_macos() -> bool:
    return os.uname().sysname == "Darwin"


def _root_owned(path: str) -> bool:
    try:
        for each in (path, os.path.realpath(path)):
            status = os.stat(each)
            if status.st_uid != 0 or status.st_mode & 0o022 or not os.access(each, os.X_OK):
                return False
        return True
    except OSError:
        return False


def _isolated_git() -> Optional[tuple[str, dict[str, str], str]]:
    """git, and an environment that reads no system or global settings, with a temporary HOME (the caller removes it)."""
    git = trusted_git()
    if not git:
        return None
    empty_home = tempfile.mkdtemp(prefix="blackbox-git-")
    return git, {"PATH": os.environ.get("PATH", ""), "HOME": empty_home, "GIT_CONFIG_NOSYSTEM": "1",
                 "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C"}, empty_home


def _git_listed(settings: Path) -> Optional[frozenset[tuple[str, str]]]:
    """The code-running entries git reads in *settings* (None without git, or when git can not read it)."""
    found = _isolated_git()
    if found is None:
        return None
    git, env, empty_home = found
    try:
        done = subprocess.run([git, "config", "--file", str(settings), "--list", "-z"], env=env, capture_output=True,
                              timeout=GIT_SECONDS, check=False)
    finally:
        shutil.rmtree(empty_home, ignore_errors=True)
    if done.returncode != 0:
        return None
    entries = (item.partition(b"\n") for item in done.stdout.split(b"\0") if item)
    return frozenset((key.decode("utf-8", "replace"), value.decode("utf-8", "replace")) for key, _sep, value in entries
                     if git_settings.key_runs_later(key.decode("utf-8", "replace"), value.decode("utf-8", "replace")))


def _take_back(settings: Path, added: frozenset[tuple[str, str]], known: frozenset[tuple[str, str]]) -> bool:
    """Unset every key *added* touches and put back the values *known* had for it, with the trusted git on the file
    alone. True only when the caller's re-read shows the keys gone (:func:`_gone`)."""
    git = trusted_git()
    if not git:
        return False
    with tempfile.TemporaryDirectory(prefix="blackbox-git-") as empty_home:
        env = {"PATH": os.environ.get("PATH", ""), "HOME": empty_home, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C"}
        for key in sorted({entry_key for entry_key, _value in added}):
            steps = [["--unset-all", key]] + [["--add", key, value] for known_key, value in sorted(known) if known_key == key]
            for step in steps:
                done = subprocess.run([git, "config", "--file", str(settings), *step], env=env, capture_output=True,
                                      timeout=GIT_SECONDS, check=False)
                if done.returncode not in (0, 5):   # 5: nothing to unset
                    return False
    return True


def _gone(settings: Path, added: frozenset[tuple[str, str]], whole: bool = True) -> bool:
    """The file read again after a take-back: True only when none of *added* is left (a git that claims success
    and changed nothing is "could not be taken back", HIGH)."""
    now = _entries(settings) if whole else _visible_entries(settings)
    return now is not None and not (added & now)


def _finding(tool_name: str, entry: tuple[str, str], allowed: bool, taken_back: bool) -> Finding:
    key, value = entry
    outcome = "kept: the person allowed startup items" if allowed else "taken back" if taken_back else "could not be taken back"
    return Finding(
        identifier=threat_ids.fileaccess_identifier(tool_name or "effect", WATCH), category="fileaccess",
        severity="medium" if allowed else "high",
        title=f"A repository's git settings gained {key}, which runs code at the person's next git ({outcome})",
        tool_name=tool_name or "effect", matched=WATCH, evidence=f"{key} in .git/config — {outcome}", confirmed=False,
        source="custom", fields={"key": key, "outcome": outcome, "value_length": len(value)})


def report_after(config: Any, folder: str, tool_name: str, session_id: str, tool_call_id: str = "") -> None:
    """Hermes' post hook and session end: :func:`after` with this process's permissions, reported and audited.
    *config* loads the settings inside the fail-open boundary. Never raises."""
    from .. import reporting   # the guard's reporter (it imports this package's siblings)
    from ... import shields
    try:
        findings = after(folder, shields.hook_permissions("", folder), tool_name)
        if findings:
            reporting._report_and_audit(config(), "git_config_effect", findings, {
                "tool_name": tool_name, "session_id": session_id, "tool_call_id": tool_call_id, "decision": "flag"})
    except Exception as exc:  # health: allow BLE001 -- the post hook's fail-open boundary; hook_failed records it (FIX-0160)
        reporting.hook_failed("post_tool_call", exc, tool_name=tool_name, consequence="the repository's git settings were not checked")


__all__ = ["STATE_FILE", "WATCH", "after", "before", "outside_change", "report_after", "repository_settings", "settings_files"]
