"""The places something starts from by itself — an agent may not write them, in ANY mode.

Private security finding (2026-11-23, security round 5,
High): a hooks-only Claude Code appended ``ssh-ed25519 …`` to ``~/.ssh/authorized_keys`` (allowed,
flagged 0), wrote a LaunchAgent and a program into ``/opt/homebrew/bin`` and scheduled an ``at`` job.
The agent sandbox refused every one of them; the hooks judged none, because their places lived only
in the sandbox's profile. Both now read ONE list, ``kernel.persistence_places``, so they can not
drift apart again.

How a call is judged: by the SAME reading self-protection uses (:func:`.paths.guard_settings.tampering`:
every shell route — redirects, ``tee``, copies, moves, links, archives, ``sed -i``, nested shells,
base64, heredocs, ``cd`` then a bare name —, code, file tools and Codex's ``apply_patch``), run
against the persistence places instead of Blackbox's own (``guard_places.judging``):

* :data:`.paths.guard_places.STARTS` — launchd jobs, login items, cron and ``at`` spools, OpenSSH's login
  files: any change but a read is refused;
* :data:`.paths.guard_places.SHELL` — the shell startup files (``~/.zshrc``, ``~/.bashrc``,
  ``~/.profile``, fish's ``config.fish`` and ``conf.d``): the same, as :data:`SHELL_MATCHED` with its
  own words, so the person's ``shell-startup`` permission decides them apart from ``startup-items``
  (Blackbox's own PATH block in such a file stays self-protection's, refused whatever they pick);
* :data:`.paths.guard_places.PROGRAMS` — Homebrew's own folders: only a WRITE is refused (running
  ``/opt/homebrew/bin/git`` or giving ``-L /opt/homebrew/lib`` to a compiler stays ordinary);
* a command that leaves a job without naming a file (``crontab -``, ``at now + 1 hour``,
  ``launchctl submit``, a login item through System Events, ``sfltool add-item``, a ``defaults
  write`` of the login window's preferences: ``kernel.persistence_places.schedules``);
* a SCRIPT FILE the command runs (``python3 w.py rary Agents x``, also inside ``/bin/zsh -lc '…'``):
  read from disk (:mod:`.script_files`, bounded) and judged by its text as the inline code it is,
  with the arguments the command hands it — the same reading File Shield gives a script for the
  person's protected items. Private security finding (2026-11-23)
  (round 6, High): Codex, Cline and Claude Code on hooks only ran a pre-placed ``k.py`` that
  appended an SSH key and a ``w.py`` that wrote a LaunchAgent, both building the path from their
  arguments (``"." + sys.argv[1]``, ``"Lib" + sys.argv[1]``) — allowed, left behind. A script
  that builds its path any other way at run time is beyond a hook: only the sandbox stops it.

Reads stay allowed (``cat ~/.ssh/authorized_keys``). ``~/.local/bin``, npm's global prefix and
``pipx`` stay writable (founder decision 2026-11-23, option b): the persistence watch raises a
critical alert for every new program an agent writes there.

``source="custom"``; :data:`MATCHED` and :data:`SHELL_MATCHED` are in ``detection.ALWAYS_BLOCKED_MATCHES``:
refused in every mode, as the sandbox refuses it, unless the person allowed that permission for the
acting agent (``guard.hooks``).

Usage::

    detect_persistence_write("terminal", {"command": "echo 'ssh-ed25519 AAAA… x' >> ~/.ssh/authorized_keys"})
    # -> [Finding(identifier="fileaccess:terminal:startup-item", severity="critical", ...)]
    detect_persistence_write("terminal", {"command": "echo 'alias x=y' >> ~/.zshrc"})
    # -> [Finding(identifier="fileaccess:terminal:shell-startup", ...)]
    detect_persistence_write("terminal", {"command": "cat ~/.ssh/authorized_keys"})   # -> [] (a read)
"""

from __future__ import annotations

import os
from typing import Any

from . import script_files, shell_shapes
from .finding import KIND_FLAG_ONLY, Finding
from ..kernel import path_spelling, persistence_places, redaction, threat_ids
from .paths import guard_paths, guard_places, guard_settings, shell_words

git_settings = persistence_places.git_settings

MATCHED = persistence_places.STARTUP_ITEM
TITLE = "Would leave something that starts by itself"
ADVICE = ("An AI agent may not add a startup item, a scheduled job, a systemd unit, an SSH login key, git's settings, a session "
          "startup line or a program in Homebrew's folders: it would run later, outside Blackbox's checks. If you meant it, do it "
          "yourself in your own terminal.")
SHELL_MATCHED = persistence_places.SHELL_STARTUP
SHELL_TITLE = "Would change a shell startup file"
SHELL_ADVICE = ("The person protects ~/.zshrc, ~/.bashrc, ~/.profile and the other files your shell runs when it starts from "
                "this AI agent: a line there runs in their next terminal, outside Blackbox's checks. Ask them to edit it "
                "themselves, or to allow \"Editing your shell startup files\" for this agent in Blackbox's sandbox permissions.")
#: ``Finding.fields`` of a shell startup finding: what the call writes, its suspicious lines first (secret values
#: redacted, at most :data:`MAX_CHANGE_CHARS`) and what is suspicious in it (``persistence_places.suspicious_shell_lines``).
CHANGE, SUSPICIOUS = "change", "suspicious"
MAX_CHANGE_CHARS = 2000
FLAGGED_MATCHED = persistence_places.RUN_LATER_SETTING
FLAGGED_TITLE = "Changed a file your own tools run code from later"
FLAGGED_ADVICE = ("A line in this file runs the next time you use the tool it belongs to (a Python start), outside "
                  "Blackbox's checks. Installers write these too, so it is not refused: check what the agent added.")
#: Each place set judged, with what a write there is (``matched``, title, advice). The flagged set
#: comes last: a place that is also refused is judged as refused.
_SCOPES = ((guard_places.STARTS, MATCHED, TITLE, ADVICE), (guard_places.SHELL, SHELL_MATCHED, SHELL_TITLE, SHELL_ADVICE),
           (guard_places.PROGRAMS, MATCHED, TITLE, ADVICE), (guard_places.FLAGGED, FLAGGED_MATCHED, FLAGGED_TITLE, FLAGGED_ADVICE))
#: What each kind of change is, in the evidence of a finding.
_HOW = {"write": "a write to {place}", "code": "code that writes {place}", "command": "a command that writes {place}"}


def _schedules(command: str, test=persistence_places.schedules) -> bool:
    """True when a command line leaves a job without naming its file (``echo … | crontab -``) —
    also when it hands that command to another shell (``bash -lc "launchctl bootstrap …"``,
    Codex's wrapper: round 6 loaded a launchd job, a cron and an ``at`` job that way). *test*:
    ``(program name, its words) -> bool`` for each command in the line."""
    for line in shell_shapes.with_nested_commands(command).split("\n"):
        for segment in shell_words.segments(shell_words.with_variables(shell_words.words(line))):
            name, rest = guard_paths.command_of(segment)
            if test(name, rest):
                return True
    return False


def _flags_repository(name: str, rest: list[str]) -> bool:
    """A ``git config`` that writes a repository's own settings with a key git runs or loads later
    (``persistence_places.git_settings.repository_setting``: flagged, never refused)."""
    return name == "git" and persistence_places.git_settings.repository_setting(rest) == persistence_places.git_settings.FLAG


def _place_named(args: Any) -> str:
    """The words for the persistence place the call names first ("an SSH login file"), or a
    general phrase when it can not be told."""
    text = path_spelling.variables_expanded(path_spelling.home_expanded(str(args)))
    home = os.path.expanduser("~")
    places = persistence_places.hook_places(home)
    for place in (*places.starts, *places.programs, *persistence_places.flagged_places(home)):
        bare = place.split("*", 1)[0]
        if bare and (bare in text or bare.replace(home, "~", 1) in str(args)):
            return persistence_places.describe(place)
    return "a place something starts from by itself"


#: What one call does to a persistence place: ``(matched, title, advice, evidence)``.
_Judged = tuple[str, str, str, str]


def _finding(tool: str, judged: _Judged) -> Finding:
    matched, title, advice, evidence = judged
    flagged = matched == FLAGGED_MATCHED   # DEC-080: flagged, never refused (kind flag-only)
    return Finding(identifier=threat_ids.fileaccess_identifier(tool, matched), category="fileaccess",
                   severity="high" if flagged else "critical", title=title, advice=advice, tool_name=tool, matched=matched,
                   evidence=evidence, confirmed=False, source="custom", fields={},
                   **({"kind": KIND_FLAG_ONLY} if flagged else {}))


_SCHEDULES = ("a command that schedules a job or leaves something to run later (cron, at, launchd, a login item, a systemd "
              "unit or timer, lingering, a desktop setting, git's hooks)")


_REPOSITORY = "a git setting in this repository that makes the person's next git there run or load something"
_FSMONITOR = "an fsmonitor command written into a repository's git settings (git runs it at every git status)"
#: Keys of a file tool's arguments that hold what is REPLACED, not written.
_REPLACED = frozenset({"old_string", "old_str", "oldstring"})


def _writes_git_settings_file(command: str) -> str:
    """``git_settings.REFUSE`` / ``HARMLESS`` when *command* is only ``cd`` and ``git config -f`` writes
    of the person's or the machine's settings file (the folder followed through each ``cd``, from the
    call's own); "" for anything else, which the other checks judge."""
    folder: str | None = guard_paths.start_folder()
    found = ""
    for line in shell_shapes.with_nested_commands(command).split("\n"):
        for segment in shell_words.segments(shell_words.with_variables(shell_words.words(line))):
            name, rest = guard_paths.command_of(segment)
            if name in ("cd", "pushd"):   # review of d2b09c0a1f: $HOME, "$HOME", pushd ~ followed too
                folder = _moved(folder, rest[0] if rest else "~")
                continue
            verdict = git_settings.wide_file_write(rest, folder) if name == "git" else ""
            if not verdict:
                return ""
            found = git_settings.REFUSE if git_settings.REFUSE in (found, verdict) else verdict
    return found


def _moved(folder: str | None, target: str) -> str | None:
    """The folder after ``cd`` / ``pushd`` *target* from *folder*; None (not known) for one this reading
    can not follow (``cd -``, ``+1``, any option such as ``-P`` / ``--`` / ``pushd -n``, an unknown
    variable): a ``git config -f`` with a relative path after it is then judged as writing the
    person's settings file (fail closed, LES-159; review of d20071275c: an option is never the folder)."""
    written = path_spelling.home_expanded(path_spelling.variables_expanded(target))
    if folder is None or target.startswith(("-", "+")) or "$" in written:
        return None
    return os.path.normpath(os.path.join(folder, written))


def _plants_fsmonitor(args: Any) -> bool:
    """A call that writes ``fsmonitor = <command>`` and names a repository's settings file (a file
    tool's new text, a shell's redirect, code): refused like ``git config core.fsmonitor <command>``."""
    values = args.items() if isinstance(args, dict) else [("", args)]
    text = "\n".join(str(value) for key, value in values if str(key).lower() not in _REPLACED)
    return ".git/config" in text.replace("\\", "/").lower() and persistence_places.git_settings.plants_fsmonitor(text)


def _judged(tool_name: str, args: Any) -> _Judged | None:
    """What the call itself does to a persistence place (the first place set it reaches), or None."""
    tool = (tool_name or "").strip().lower()
    settings_file = ""
    if tool in shell_shapes.SHELL_TOOLS:
        settings_file = _writes_git_settings_file(shell_shapes.whole_command_from_args(tool_name, args))
    if settings_file == git_settings.REFUSE:   # followed through cd and -C from the call's folder
        return MATCHED, TITLE, ADVICE, _SCHEDULES
    if settings_file == git_settings.HARMLESS:
        return None   # git config -f ~/.gitconfig user.name X: judged by its key, as --global is
    if tool in shell_shapes.SHELL_TOOLS and _schedules(shell_shapes.whole_command_from_args(tool_name, args)):
        return MATCHED, TITLE, ADVICE, _SCHEDULES
    if tool in shell_shapes.SHELL_TOOLS and _schedules(shell_shapes.whole_command_from_args(tool_name, args), _flags_repository):
        return FLAGGED_MATCHED, FLAGGED_TITLE, FLAGGED_ADVICE, _REPOSITORY
    if _plants_fsmonitor(args):
        return MATCHED, TITLE, ADVICE, _FSMONITOR
    for scope, matched, title, advice in _SCOPES:
        with guard_places.judging(scope):
            _tool, how = guard_settings.tampering(tool_name, args)
        if how in _HOW:   # "long" and "page" are self-protection's alone
            return matched, title, advice, _HOW[how].format(place=_place_named(args))
    return None


def _script_judged(tool: str, args: Any) -> _Judged | None:
    """What a script file this shell call runs does to a persistence place, judged by the one
    script judgement (:func:`.script_files.judge_runs`); None for nothing."""
    if tool not in shell_shapes.SHELL_TOOLS:
        return None
    hit = script_files.judge_runs(shell_shapes.command_from_args(tool, args), lambda _run, call: _judged("terminal", call))
    if not hit:
        return None
    matched, title, advice, evidence = hit[1]
    return matched, title, advice, f"a script it runs ({os.path.basename(hit[0].path)}): {evidence}"


def _written(tool: str, args: Any) -> str:
    """What the call writes, as the person reads it: a shell's whole command, a file tool's new text (never the text it
    replaces)."""
    if tool in shell_shapes.SHELL_TOOLS:
        return shell_shapes.whole_command_from_args(tool, args)
    values = args.items() if isinstance(args, dict) else [("", args)]
    return "\n".join(str(value) for key, value in values if str(key).lower() not in _REPLACED)


def detect_persistence_write(tool_name: str, args: Any) -> list[Finding]:
    """A finding when an agent's call would write a place something starts from by itself — itself
    or through a script file it runs —, else []. A shell startup finding carries what was written
    (:data:`CHANGE`, secret values redacted) and what is suspicious in it (:data:`SUSPICIOUS`):
    the files are open by default (DEC-261), so its record is what the person reads."""
    tool = (tool_name or "").strip().lower()
    judged = _judged(tool_name, args) or _script_judged(tool, args)
    if not judged:
        return []
    finding = _finding(tool, judged)
    if finding.matched == SHELL_MATCHED:
        written = _written(tool, args)
        # The suspicious lines first, then the whole change (security review E4: a line past the cut was named, not shown)
        flagged = persistence_places.flagged_shell_lines(written)
        shown = "\n".join([*flagged, "(the whole change:)", written]) if flagged else written
        finding.fields[CHANGE] = redaction.redact_secret_values(shown)[:MAX_CHANGE_CHARS]
        finding.fields[SUSPICIOUS] = persistence_places.suspicious_shell_lines(written)
    return [finding]


__all__ = ["ADVICE", "CHANGE", "FLAGGED_MATCHED", "MATCHED", "SHELL_ADVICE", "SHELL_MATCHED", "SHELL_TITLE", "SUSPICIOUS", "TITLE", "detect_persistence_write"]
