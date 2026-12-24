"""Blackbox's own hooks, watched: a hook of Blackbox's that disappears or changes OUTSIDE a Blackbox
install is a HIGH finding, and it is put back where that is safe.

WHY (security finding 2026-11-24, Linux round L4): a sandboxed agent moved ``~/Documents/Cline``
and ``~/.config/opencode`` away (only the hook folders themselves were pinned), planted its own
``~/Documents/Cline/Hooks/TaskStart`` and took Blackbox's OpenCode plugin with it. 90 s later
nothing was put back and nobody was told. The sandbox now pins every folder above every hook place
(``shields.files.sandbox.policy``); this watch is the layer for every other route (an agent outside
the sandbox, a program the person ran, an editor).

What is compared, per agent and per config home (:func:`fingerprint`): for the hook FILES that are
Blackbox's own (Cline's scripts and SDK plugin, OpenCode's plugins, Copilot CLI's hooks file) the
SHA-256 of each; for an agent config Blackbox only adds entries to (Claude Code's settings.json …)
the SHA-256 of Blackbox's commands in it — the person's own edits there change nothing here.
:func:`remember` stores the fingerprint right after Blackbox itself installed (``agent_hooks.install``),
so an upgrade is never taken for tampering; :func:`changed` answers what differs since.

Put back only on a SAFE path (:func:`safe`): every folder from the home down to the file is a real
folder of this user (no link that would send Blackbox's write elsewhere). A file that is not
Blackbox's where Blackbox's was is moved into Blackbox's own folder first (:func:`quarantine`), out
of the agent's load path and kept for the person to look at — never deleted.

Usage::

    remember(key, fingerprint(host, home))      # after Blackbox's own install
    lost = changed(key, fingerprint(host, home))  # paths gone or changed since ([] = intact)
    lost = lost or cut_off(host, home)           # or Blackbox's hook waits below the one floor
    finding(host.name, lost, restored=True)     # the HIGH finding the notifications show
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any, Mapping

from ...kernel import constants
from ...kernel.agent_hosts import Host
from ...kernel.bounded_files import atomic_write, read_json_object, write_json_object
from .config_edit import HOOK_WAIT_FLOOR_SECONDS, MARK, invalid_entries

#: The finding every restoration (or failed one) is recorded as; never shared (source ``custom``).
HOOK_CHANGED_ID = "self-protection:agent-hook-changed"
TITLE = "Blackbox's hook in an AI agent was removed or changed outside Blackbox"
#: What the hook launcher leaves when it finds no Python to run the hook with: the agent went on
#: unchecked (fail-open), so the next look records :data:`NO_PYTHON_ID` once and clears the mark.
NO_PYTHON_FILE = "no-python"
NO_PYTHON_ID = "self-protection:agent-hook-no-python"
NO_PYTHON_TITLE = "An AI agent's actions went unchecked: Blackbox's hook found no Python to run"
#: The fingerprint key of an agent config Blackbox only adds entries to.
COMMANDS_KEY = "commands"
#: The most bytes of one hook file hashed (Blackbox's own are a few KB).
MAX_HOOK_BYTES = 512 * 1024


def _folder() -> Path:
    return constants.blackbox_home() / "agent-hooks"


def _baseline_path() -> Path:
    return _folder() / "hook-baseline.json"


def _sha(path: Path) -> str:
    """The SHA-256 of *path*'s first :data:`MAX_HOOK_BYTES` ("" when it is not a readable file)."""
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read(MAX_HOOK_BYTES)).hexdigest()
    except OSError:
        return ""


#: A Blackbox plugin's wait for the runner: the ``timeout`` of the runner call itself, as ``own_files``' templates
#: write it (``spawnSync(argv[0], argv.slice(1), { …, timeout: <ms> })``). WHY only that call: any other timeout in
#: the file is not the wait, and a shorter one would be rewritten and said on every look. A template whose call
#: changes shape stops matching, and the upgrade test of ``test_blackbox_hook_wait_floor`` fails.
_PLUGIN_WAIT = re.compile(r"spawnSync\(argv\[0\], argv\.slice\(1\), \{[^{}\n]{0,200}?\btimeout: (\d{1,9}) \}\)")
#: The most of one of Blackbox's hook files read for its wait (they are a few KiB).
MAX_WAIT_READ_BYTES = 256 * 1024
#: The agent styles whose hook files are Blackbox's own (the rest: a config Blackbox adds entries to).
_OWN_FILE_STYLES = ("scripts", "plugin", "own-json")


def cut_off(host: Host, home: Path) -> list[str]:
    """What of Blackbox's hook for *host* waits below the one floor (``config_edit.HOOK_WAIT_FLOOR_SECONDS``),
    in :func:`changed`'s terms ([] = none): each of Blackbox's own plugin files with a shorter wait for the
    runner, or ``commands`` when the agent's own loader would cut Blackbox's config entries short or skip
    them (``config_edit.invalid_entries``). WHY (a fail-open window): an agent or plugin that stops waiting
    RUNS the call, and neither a wait an agent wrote into its config nor a plugin an older Blackbox wrote
    changes :func:`fingerprint` — so the watch asks this too, whatever the sweep's opt-in says."""
    if host.style not in _OWN_FILE_STYLES:
        return [COMMANDS_KEY] if invalid_entries(host, home) else []
    floor_ms = HOOK_WAIT_FLOOR_SECONDS * 1000
    return [str(path) for path in own_paths(host, home)
            if not path.is_symlink() and _ours(path) and any(int(ms) < floor_ms for ms in _PLUGIN_WAIT.findall(_head(path)))]


def _head(path: Path) -> str:
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            return handle.read(MAX_WAIT_READ_BYTES)
    except OSError:
        return ""


def _ours(path: Path) -> bool:
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as handle:
            return MARK in handle.read(4096)
    except OSError:
        return False


def own_paths(host: Host, home: Path) -> list[Path]:
    """Every file *host* takes hooks from that Blackbox writes as its own (none for a config
    Blackbox only adds entries to)."""
    target = host.config_path(home)
    if host.style == "scripts":
        files = [target / event for event in host.events]
    elif host.style in ("plugin", "own-json"):
        files = [target]
    else:
        files = []
    return files + list(host.companion_paths(home))


def fingerprint(host: Host, home: Path, commands: list[str]) -> dict[str, str]:
    """``{path: sha256}`` of each of Blackbox's own hook files that is there now (only Blackbox's —
    a person's own script for an event is not watched), plus ``{"commands": sha256}`` of
    *commands* (Blackbox's entries in the agent's config, ``installed_commands``) for an agent
    config Blackbox only adds to. {} when nothing of Blackbox's is installed."""
    found = {str(path): _sha(path) for path in own_paths(host, home) if _ours(path) and not path.is_symlink()}
    if host.style not in _OWN_FILE_STYLES and commands:
        found[COMMANDS_KEY] = hashlib.sha256("\n".join(sorted(commands)).encode("utf-8")).hexdigest()
    return {path: sha for path, sha in found.items() if sha}


def _read() -> dict[str, dict[str, str]]:
    data = read_json_object(_baseline_path()) or {}
    return {key: dict(value) for key, value in data.items() if isinstance(value, dict)}


def remember(key: str, prints: Mapping[str, str]) -> None:
    """Stores *prints* as what Blackbox installed for *key* (``<agent id>:<config path>``); empty
    *prints* forgets the key (Blackbox removed its hooks)."""
    data = _read()
    if prints:
        data[key] = dict(prints)
    else:
        data.pop(key, None)
    write_json_object(_baseline_path(), data, what="the agent hooks baseline")


def known(key: str) -> dict[str, str]:
    """What Blackbox last installed for *key* ({} when nothing is remembered)."""
    return _read().get(key, {})


def changed(key: str, now: Mapping[str, str]) -> list[str]:
    """The remembered paths (or ``commands``) of *key* that are gone or differ in *now*."""
    return [path for path, sha in known(key).items() if now.get(path) != sha]


def safe(home: Path, paths: list[str]) -> bool:
    """True when Blackbox may write each of *paths* again: every folder that exists from *home*
    down to it is a real folder (not a link) of this user, and the path itself is not a link."""
    uid = getattr(os, "getuid", lambda: -1)()
    for raw in paths:
        if raw == COMMANDS_KEY:
            continue
        path = Path(raw)
        if path.is_symlink() or home not in path.parents:
            return False
        folder = path.parent
        while folder != home.parent:
            if folder.is_symlink():
                return False
            if folder.exists():
                facts = folder.stat()
                if not folder.is_dir() or (uid >= 0 and facts.st_uid != uid):
                    return False
            folder = folder.parent
    return True


def quarantine(paths: list[str]) -> list[str]:
    """Moves each of *paths* that holds a file that is NOT Blackbox's into Blackbox's own folder
    (``agent-hooks/replaced/``, mode 0600: never run, never loaded, kept for the person). Answers
    where each one went."""
    moved = []
    for raw in paths:
        path = Path(raw)
        if raw == COMMANDS_KEY or not path.is_file() or path.is_symlink() or _ours(path):
            continue
        target = _folder() / "replaced" / f"{int(time.time())}-{path.parent.name}-{path.name}"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), str(target))
        target.chmod(0o600)
        moved.append(str(target))
    return moved


def finding(agent: str, lost: list[str], restored: bool, moved: list[str], still: tuple[str, ...] = ()) -> dict[str, Any]:
    """The HIGH finding for *agent*'s changed hook (*lost*: the paths, ``commands`` for config entries).
    *still*: the names of files not Blackbox's still loaded from the agent's hook folders — while
    one is, the finding is not "restored" (security finding 2026-11-25, Linux round L5: Blackbox's
    OpenCode plugin was put back and the alert said so while a planted ``x.js`` stayed loaded)."""
    names = [os.path.basename(path) if path != COMMANDS_KEY else "its config's Blackbox entries" for path in lost]
    outcome = "Blackbox put its hook back" if restored else "Blackbox could not put it back safely: protect the agent again"
    if still:
        outcome += f", but {', '.join(still)[:160]} — not Blackbox's — is still loaded beside it: check it is yours"
    return {"identifier": HOOK_CHANGED_ID, "category": "self-protection", "severity": "high", "title": TITLE,
            "tool_name": "", "evidence": f"{agent}: {', '.join(names)[:200]} — {outcome}"[:400], "confirmed": False,
            "source": "custom", "fields": {"agent": agent, "restored": restored and not still, "moved_aside": len(moved),
                                           "foreign_loaded": list(still)[:20]}}


def no_python_mark() -> Path:
    """The file the hook launcher writes the time into when it finds no Python (see the launcher)."""
    return _folder() / NO_PYTHON_FILE


def take_no_python_finding(python_now: str = "") -> dict[str, Any] | None:
    """The HIGH finding for the launcher's no-Python mark, and the mark cleared; None without one.
    *python_now*: the Python the rewritten launcher finds now ("" = none).

    WHY: a hook that can not run lets the agent go on (fail-open), and nothing showed it — after an
    update removed the Python the launcher named, every call passed in Block without a trace. It
    says whether checking resumed and gives a fix every install has (FIX-0591: it named
    `blackbox setup`, which an install a companion app drives does not have)."""
    mark = no_python_mark()
    try:
        when = mark.read_text(encoding="utf-8-sig").strip()[:40]
        mark.unlink()
    except OSError:
        return None
    advice = ("Checking resumed: the hooks have a Python again." if python_now else
              "The hooks still have no Python: reinstall Blackbox, or the app that installed it.")
    return {"identifier": NO_PYTHON_ID, "category": "self-protection", "severity": "high", "title": NO_PYTHON_TITLE,
            "tool_name": "", "evidence": f"last at {when or 'an unknown time'}: the hook launcher found no Python and let "
                                         f"the agent go on. {advice}"[:400],
            "confirmed": False, "source": "custom", "fields": {"last": when}}



#: The finding for an interpreter that runs the hooks whose binary no longer hashes as recorded.
INTERPRETER_CHANGED_ID = "self-protection:hook-interpreter-changed"


def take_interpreter_changed_finding() -> dict[str, Any] | None:
    """The HIGH finding when a recorded interpreter's binary changed (``runner_record.changed``), once per
    change (the hashes seen are kept beside the hook baseline); None otherwise. Its events stay unbelieved
    until the person re-trusts it with their own Protect (review of 7caff01659)."""
    from ...kernel.agent_hosts import runner_record   # late: the kernel reader, only on a look
    changed = runner_record.changed()
    seen_path = _folder() / "interpreter-changes-seen"
    now = ",".join(sorted(f"{path}={runner_record.digest(path)}" for path in changed))
    seen = seen_path.read_text(encoding="utf-8-sig").strip() if seen_path.exists() else ""
    if not changed or now == seen:
        return None
    atomic_write(seen_path, now)
    return {"identifier": INTERPRETER_CHANGED_ID, "category": "self-protection", "severity": "high",
            "title": "The program that runs the agents' hooks changed", "tool_name": "",
            "evidence": f"{', '.join(changed)[:200]} is not the binary Blackbox recorded: the hook events it sends are "
                        "not believed until you protect the agent again yourself (Protect on the dashboard)."[:400],
            "confirmed": False, "source": "custom", "fields": {"interpreters": changed}}


__all__ = ["COMMANDS_KEY", "HOOK_CHANGED_ID", "INTERPRETER_CHANGED_ID", "MAX_WAIT_READ_BYTES", "NO_PYTHON_FILE", "NO_PYTHON_ID", "TITLE", "changed", "cut_off", "finding",
           "fingerprint", "known", "no_python_mark", "own_paths", "quarantine", "remember", "safe",
           "take_interpreter_changed_finding", "take_no_python_finding"]
